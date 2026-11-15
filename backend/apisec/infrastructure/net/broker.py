"""The scope-aware request broker: the only component allowed to send HTTP to targets."""

from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpcore
import httpx

from apisec.domain.enums import DESTRUCTIVE_METHODS, SAFE_METHODS, STATE_CHANGING_METHODS
from apisec.domain.errors import ApisecError, PolicyViolation, ScopeViolation
from apisec.domain.scope import ScopeDecision, ScopePolicy
from apisec.domain.urls import NormalizedUrl, UrlError, normalize_url
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits, TokenBucket
from apisec.infrastructure.net.resolver import Resolver, ScopeBlocked
from apisec.infrastructure.net.transport import ScopedTransport

USER_AGENT = "APIsec/0.1 (+authorized-security-testing)"
_HOP_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key")


class HostStopped(ApisecError):
    code = "host_stopped"
    http_status = 503


class TransportFailure(ApisecError):
    code = "transport_failure"
    http_status = 502


@dataclass(frozen=True)
class AuthMaterial:
    """Resolved credentials for one named synthetic identity. Lives only in worker memory."""

    name: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    role: str = ""

    def secret_values(self) -> tuple[str, ...]:
        vals = list(self.headers.values()) + list(self.cookies.values())
        out = []
        for v in vals:
            out.append(v)
            if " " in v:
                out.append(v.split(" ", 1)[1])
        return tuple(out)


@dataclass
class BrokerResponse:
    method: str
    url: str
    status: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes
    truncated: bool
    elapsed_ms: float
    remote_ip: str | None
    request_headers: dict[str, str]
    request_body: bytes
    redirects: list[dict[str, Any]] = field(default_factory=list)
    blocked_redirect: dict[str, Any] | None = None
    auth_context: str | None = None
    attempts: int = 1

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    def json(self) -> Any:
        import json

        return json.loads(self.body)

    def header_values(self, name: str) -> list[str]:
        return [v for k, v in self.raw_headers if k.lower() == name.lower()]


@dataclass
class BlockRecord:
    url: str
    reason: str
    detail: str
    purpose: str
    at: float = field(default_factory=time.time)


ExchangeHook = Callable[[BrokerResponse, str], Awaitable[None] | None]


class RequestBroker:
    def __init__(
        self,
        policy: ScopePolicy,
        limits: Limits | None = None,
        *,
        budget: Budget | None = None,
        cancel: CancelToken | None = None,
        resolver: Resolver | None = None,
        verify_tls: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
        on_exchange: ExchangeHook | None = None,
    ) -> None:
        self.policy = policy
        self.limits = limits or Limits()
        self.budget = budget or Budget(self.limits.total_requests)
        self.cancel = cancel or CancelToken()
        self.blocked: list[BlockRecord] = []
        self.on_exchange = on_exchange
        self._scoped = transport if transport is not None else ScopedTransport(policy, resolver, verify_tls)
        timeout = httpx.Timeout(
            self.limits.read_timeout, connect=self.limits.connect_timeout, pool=self.limits.total_timeout
        )
        self._client = httpx.AsyncClient(
            transport=self._scoped,
            timeout=timeout,
            follow_redirects=False,  # redirects are followed here, one scope check per hop
            trust_env=False,  # never inherit HTTP(S)_PROXY or netrc credentials
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        self._global_sem = asyncio.Semaphore(self.limits.global_concurrency)
        self._host_sem: dict[str, asyncio.Semaphore] = defaultdict(
            lambda: asyncio.Semaphore(self.limits.per_host_concurrency)
        )
        self._global_bucket = TokenBucket(self.limits.global_rps)
        self._host_bucket: dict[str, TokenBucket] = defaultdict(lambda: TokenBucket(self.limits.per_host_rps))
        self._errors: dict[str, int] = defaultdict(int)
        self._rate_limited: dict[str, int] = defaultdict(int)
        self._stopped: dict[str, str] = {}
        self.stats: dict[str, int] = defaultdict(int)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> RequestBroker:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # ---- policy gates -----------------------------------------------------------------
    def check_url(self, url: str, purpose: str = "") -> NormalizedUrl:
        try:
            n = normalize_url(url)
        except UrlError as exc:
            self._block(url, ScopeDecision(False, "invalid_url", detail=str(exc)), purpose)
            raise ScopeViolation(f"invalid URL: {exc}", url=url, reason="invalid_url") from exc
        d = self.policy.evaluate_url(n)
        if not d.allowed:
            self._block(url, d, purpose)
            raise ScopeViolation(f"out of scope: {d.reason}", url=url, reason=d.reason, detail=d.detail)
        return n

    def _block(self, url: str, d: ScopeDecision, purpose: str) -> None:
        self.budget.blocked += 1
        self.stats["blocked"] += 1
        if len(self.blocked) < 1000:
            self.blocked.append(BlockRecord(url[:500], d.reason, d.detail, purpose))

    def check_method(self, method: str, intent: str) -> None:
        m = method.upper()
        if m in SAFE_METHODS:
            return
        if m in DESTRUCTIVE_METHODS:
            raise PolicyViolation("destructive methods are disabled", method=m)
        if m in STATE_CHANGING_METHODS:
            if intent == "read" and m == "POST" and self.limits.allow_post_reads:
                return
            if intent == "state_change" and self.limits.allow_state_changing:
                return
            raise PolicyViolation(
                f"{m} requires explicit opt-in (allow_state_changing) and a controlled fixture", method=m
            )
        raise PolicyViolation(f"method {m} is not permitted", method=m)

    @property
    def stopped_hosts(self) -> dict[str, str]:
        return dict(self._stopped)

    # ---- the one way out --------------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: list[tuple[str, str]] | dict[str, str] | None = None,
        content: bytes | str | None = None,
        json: Any = None,
        auth: AuthMaterial | None = None,
        purpose: str = "",
        intent: str = "read",
        follow_redirects: bool = True,
        max_bytes: int | None = None,
    ) -> BrokerResponse:
        method = method.upper()
        self.check_method(method, intent)
        deadline = time.monotonic() + self.limits.total_timeout
        redirects: list[dict[str, Any]] = []
        current, cur_method, cur_content, cur_json = url, method, content, json
        send_auth = auth
        origin: str | None = None
        while True:
            n = self.check_url(current, purpose)
            if origin is None:
                origin = n.origin
            elif n.origin != origin:
                send_auth = None  # credentials never follow a redirect to another origin
            resp = await self._send_with_retries(
                cur_method, n, headers, params if not redirects else None, cur_content, cur_json,
                send_auth, purpose, deadline, max_bytes,
            )  # fmt: skip
            resp.redirects = redirects
            location = resp.headers.get("location")
            if not (follow_redirects and resp.status in (301, 302, 303, 307, 308) and location):
                return resp
            try:
                target = normalize_url(location, base=n.canonical_with_query)
                decision = self.policy.evaluate_url(target)
            except UrlError as exc:
                decision, target = ScopeDecision(False, "invalid_url", detail=str(exc)), None
            hop = {"status": resp.status, "from": n.canonical, "location": location[:500]}
            if not decision.allowed:
                self._block(location, decision, purpose + ":redirect")
                resp.blocked_redirect = {**hop, "reason": decision.reason, "detail": decision.detail}
                return resp
            if len(redirects) >= self.limits.max_redirects:
                resp.blocked_redirect = {**hop, "reason": "too_many_redirects", "detail": ""}
                return resp
            redirects.append(hop)
            if resp.status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                cur_method, cur_content, cur_json = "GET", None, None
            assert target is not None
            current = target.canonical_with_query

    async def _send_with_retries(
        self,
        method: str,
        n: NormalizedUrl,
        headers: dict[str, str] | None,
        params: Any,
        content: bytes | str | None,
        json: Any,
        auth: AuthMaterial | None,
        purpose: str,
        deadline: float,
        max_bytes: int | None,
    ) -> BrokerResponse:
        host = n.netloc
        attempt = 0
        while True:
            attempt += 1
            self.cancel.raise_if_cancelled()
            if host in self._stopped:
                raise HostStopped(f"requests to {host} stopped: {self._stopped[host]}", host=host)
            self.budget.consume(1, purpose)
            await self._global_bucket.acquire(self.cancel)
            await self._host_bucket[host].acquire(self.cancel)
            try:
                async with self._global_sem, self._host_sem[host]:
                    self.cancel.raise_if_cancelled()
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TransportFailure("total timeout exceeded", url=n.canonical)
                    resp = await asyncio.wait_for(
                        self._send_once(method, n, headers, params, content, json, auth, max_bytes), remaining
                    )
            except ScopeBlocked as exc:
                self.budget.refund(1, purpose)
                self._block(n.canonical, exc.decision, purpose + ":connect")
                raise ScopeViolation(
                    str(exc), url=n.canonical, reason=exc.decision.reason, detail=exc.decision.detail
                ) from exc
            except (httpx.HTTPError, httpcore.ConnectError, httpcore.TimeoutException, httpcore.NetworkError,
                    httpcore.ProtocolError, TimeoutError, OSError) as exc:  # fmt: skip
                self.stats["errors"] += 1
                self._note_error(host)
                if attempt > self.limits.max_retries:
                    raise TransportFailure(
                        f"{type(exc).__name__}: {exc}"[:300], url=n.canonical, attempts=attempt
                    ) from exc
                await self._sleep(self._backoff(attempt))
                continue
            resp.attempts = attempt
            resp.auth_context = auth.name if auth else None
            self.stats["requests"] += 1
            self._errors[host] = 0
            if resp.status in (429, 503) and "retry-after" in resp.headers or resp.status == 429:
                self._rate_limited[host] += 1
                self.stats["rate_limited"] += 1
                if self._rate_limited[host] > self.limits.max_rate_limited_per_host:
                    self._stopped[host] = "target is rate limiting us repeatedly"
                    await self._emit(resp, purpose)
                    return resp
                delay = _retry_after(resp.headers.get("retry-after"))
                if delay is None:
                    delay = self._backoff(attempt)
                if attempt <= self.limits.max_retries and delay <= self.limits.max_retry_after:
                    await self._sleep(delay)
                    continue
            await self._emit(resp, purpose)
            return resp

    async def _send_once(
        self,
        method: str,
        n: NormalizedUrl,
        headers: dict[str, str] | None,
        params: Any,
        content: bytes | str | None,
        json: Any,
        auth: AuthMaterial | None,
        max_bytes: int | None,
    ) -> BrokerResponse:
        hdrs = dict(headers or {})
        cookies: dict[str, str] = {}
        if auth is not None:
            hdrs.update(auth.headers)
            cookies = dict(auth.cookies)
        if cookies:
            jar = "; ".join(f"{k}={v}" for k, v in cookies.items())
            hdrs["Cookie"] = f"{hdrs['Cookie']}; {jar}" if hdrs.get("Cookie") else jar
        req = self._client.build_request(
            method, n.canonical_with_query, headers=hdrs, params=params or None, content=content, json=json
        )
        cap = min(max_bytes or self.limits.max_response_bytes, self.limits.max_response_bytes)
        start = time.monotonic()
        resp = await self._client.send(req, stream=True)
        try:
            chunks: list[bytes] = []
            size, truncated = 0, False
            if method != "HEAD":
                # aiter_bytes yields *decoded* data, so the cap also bounds decompression bombs.
                async for chunk in resp.aiter_bytes(chunk_size=16384):
                    size += len(chunk)
                    if size > cap:
                        chunks.append(chunk[: len(chunk) - (size - cap)])
                        truncated = True
                        break
                    chunks.append(chunk)
        finally:
            await resp.aclose()
        backend = getattr(self._scoped, "backend", None)
        return BrokerResponse(
            method=method,
            url=str(req.url),
            status=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            raw_headers=[(k, v) for k, v in resp.headers.multi_items()],
            body=b"".join(chunks),
            truncated=truncated,
            elapsed_ms=round((time.monotonic() - start) * 1000, 1),
            remote_ip=backend.last_ip.get(n.host) if backend is not None else None,
            request_headers=dict(req.headers.items()),
            request_body=req.content if isinstance(req.content, bytes) else b"",
        )

    async def _emit(self, resp: BrokerResponse, purpose: str) -> None:
        if self.on_exchange is not None:
            r = self.on_exchange(resp, purpose)
            if asyncio.iscoroutine(r):
                await r

    def _note_error(self, host: str) -> None:
        self._errors[host] += 1
        if self._errors[host] >= self.limits.max_consecutive_errors_per_host:
            self._stopped[host] = "too many consecutive transport errors"

    def _backoff(self, attempt: int) -> float:
        base = min(self.limits.backoff_base * (2 ** (attempt - 1)), self.limits.backoff_max)
        return base * (0.5 + random.random() / 2)

    async def _sleep(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            self.cancel.raise_if_cancelled()
            await asyncio.sleep(min(left, 0.2))

    async def get(self, url: str, **kw: Any) -> BrokerResponse:
        return await self.request("GET", url, **kw)


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(float(value.strip()), 0.0)
    except ValueError:
        pass
    try:
        from datetime import UTC, datetime
        from email.utils import parsedate_to_datetime

        return max((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds(), 0.0)
    except (TypeError, ValueError):
        return None
