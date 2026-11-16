"""Scope-enforcing egress proxy for things that cannot use the broker in-process.

External tools (crawlers, fuzzers) and headless browsers are pointed at this proxy. It accepts
HTTP proxy requests and CONNECT tunnels on loopback, applies the same ScopePolicy, resolves and
pins the destination address itself, and counts each request/tunnel against the scan budget.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from urllib.parse import urlsplit

from apisec.domain.errors import BudgetExceeded
from apisec.domain.scope import ScopeDecision, ScopePolicy
from apisec.domain.urls import UrlError, normalize_url
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits, TokenBucket
from apisec.infrastructure.net.resolver import Resolver, ScopeBlocked, SystemResolver, resolve_and_check

_MAX_HEADER = 64 * 1024


class ScopeProxy:
    def __init__(
        self,
        policy: ScopePolicy,
        limits: Limits | None = None,
        budget: Budget | None = None,
        cancel: CancelToken | None = None,
        resolver: Resolver | None = None,
        purpose: str = "proxy",
        allow_unsafe_methods: bool = False,
    ) -> None:
        self.policy = policy
        self.limits = limits or Limits()
        self.budget = budget or Budget(self.limits.total_requests)
        self.cancel = cancel or CancelToken()
        self.resolver = resolver or SystemResolver()
        self.purpose = purpose
        self.allow_unsafe_methods = allow_unsafe_methods
        self.blocked: list[tuple[str, str]] = []
        self.on_allow: Callable[[str, str, int], None] | None = None
        self.on_deny: Callable[[str, str], None] | None = None
        self.allowed_count = 0
        self._bucket = TokenBucket(self.limits.global_rps)
        self._sem = asyncio.Semaphore(self.limits.global_concurrency * 2)
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self, unix_path: str | None = None, host: str = "127.0.0.1", port: int = 0) -> ScopeProxy:
        # Loopback and an ephemeral port unless a caller (the outbound proxy service) says otherwise.
        self._server = await asyncio.start_server(self._accept, host, port)
        self.port = self._server.sockets[0].getsockname()[1]
        self._unix: asyncio.Server | None = None
        self.unix_path = unix_path
        if unix_path:
            # Network-isolated tools reach the proxy through this socket and nothing else.
            self._unix = await asyncio.start_unix_server(self._accept, unix_path)
        return self

    async def stop(self) -> None:
        unix = getattr(self, "_unix", None)
        if unix is not None:
            unix.close()
        if self._server is not None:
            self._server.close()
            for t in list(self._tasks):
                t.cancel()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()

    async def __aenter__(self) -> ScopeProxy:
        return await self.start()

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.ensure_future(self._handle(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _deny(self, writer: asyncio.StreamWriter, target: str, d: ScopeDecision, status: int = 403) -> None:
        self.budget.blocked += 1
        if len(self.blocked) < 1000:
            self.blocked.append((target[:300], d.reason))
        if self.on_deny is not None:
            self.on_deny(target[:300], d.reason)
        body = f"APIsec scope proxy refused this request: {d.reason} {d.detail}\n".encode()
        writer.write(
            b"HTTP/1.1 %d Forbidden\r\nContent-Type: text/plain\r\nX-Apisec-Blocked: %s\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % (status, d.reason.encode(), len(body)) + body
        )
        with contextlib.suppress(Exception):
            await writer.drain()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with self._sem:
                await self._serve(reader, writer)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, TimeoutError, OSError):
            pass
        finally:
            writer.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.limits.read_timeout)
        if len(head) > _MAX_HEADER:
            return
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            return
        method = method.upper()
        if self.cancel.cancelled:
            await self._deny(writer, target, ScopeDecision(False, "scan_cancelled"), 503)
            return
        if method == "CONNECT":
            host, _, port_s = target.rpartition(":")
            try:
                port = int(port_s)
            except ValueError:
                await self._deny(writer, target, ScopeDecision(False, "invalid_url"), 400)
                return
            host = host.strip("[]")
            decision = self.policy.evaluate_host(host, port)
            if decision.allowed and self._has_path_exclusion(host, port):
                # Inside a TLS tunnel the path is invisible, so a path-level exclusion could not
                # be honoured. Fail closed rather than let a tool wander into excluded paths.
                decision = ScopeDecision(False, "path_exclusion_unenforceable", detail=f"{host}:{port}")
            forward_head, body_len = b"", 0
        else:
            try:
                n = normalize_url(target)
            except UrlError as exc:
                await self._deny(writer, target, ScopeDecision(False, "invalid_url", detail=str(exc)), 400)
                return
            decision = self.policy.evaluate_url(n)
            if decision.allowed and n.scheme != "http":
                decision = ScopeDecision(False, "scheme_not_allowed", detail="use CONNECT for https")
            if decision.allowed and method not in ("GET", "HEAD", "OPTIONS") and not self.allow_unsafe_methods:
                decision = ScopeDecision(False, "method_not_allowed", detail=method)
            host, port = n.host, n.port
            body_len = 0
            for h in lines[1:]:
                if h.lower().startswith("content-length:"):
                    try:
                        body_len = int(h.split(":", 1)[1])
                    except ValueError:
                        decision = ScopeDecision(False, "invalid_request")
                elif h.lower().startswith("transfer-encoding:"):
                    decision = ScopeDecision(False, "chunked_request_not_supported")
            if not 0 <= body_len <= 1024 * 1024:
                decision = ScopeDecision(False, "request_body_too_large")
            parts = urlsplit(target)
            origin_form = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            kept = [h for h in lines[1:] if h and not h.lower().startswith(("proxy-", "connection:"))]
            forward_head = (f"{method} {origin_form} {version}\r\n" + "\r\n".join(kept) + "\r\nConnection: close\r\n\r\n").encode("latin-1")
        if not decision.allowed:
            await self._deny(writer, target, decision)
            return
        try:
            self.budget.consume(1, self.purpose)
        except BudgetExceeded:
            await self._deny(writer, target, ScopeDecision(False, "budget_exceeded"), 429)
            return
        await self._bucket.acquire(self.cancel)
        try:
            addrs = await resolve_and_check(self.resolver, self.policy, host, port)
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(addrs[0], port), self.limits.connect_timeout)
        except ScopeBlocked as exc:
            self.budget.refund(1, self.purpose)
            await self._deny(writer, target, exc.decision)
            return
        except (OSError, TimeoutError):
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        self.allowed_count += 1
        if self.on_allow is not None:
            self.on_allow(method, host, port)
        try:
            if method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await asyncio.wait_for(
                    asyncio.gather(self._pipe(reader, up_writer), self._pipe(up_reader, writer)),
                    self.limits.total_timeout * 4,
                )
            else:
                # Exactly one request per client connection: the validated head plus its declared
                # body. Nothing else the client sends is forwarded, so a keep-alive or pipelined
                # second request can never ride along unchecked.
                up_writer.write(forward_head)
                if body_len:
                    up_writer.write(await asyncio.wait_for(reader.readexactly(body_len), self.limits.read_timeout))
                await up_writer.drain()
                await asyncio.wait_for(self._pipe(up_reader, writer), self.limits.total_timeout)
        finally:
            up_writer.close()

    def _has_path_exclusion(self, host: str, port: int) -> bool:
        from apisec.domain.enums import ScopeKind

        for rule in self.policy.excludes:
            if rule.kind is ScopeKind.URL_PREFIX:
                p = normalize_url(rule.pattern)
                if p.host == host and p.port == port and p.path not in ("", "/"):
                    return True
        return False

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while not self.cancel.cancelled:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()
