"""Provider contract. A provider turns (system, user, JSON Schema) into text plus token counts.

Providers know nothing about tasks, projects or the database. They never receive tools, so a
model cannot act: it can only return text, which the caller validates before using.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import re
import socket
from abc import ABC, abstractmethod
from collections.abc import Awaitable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from apisec.domain.coerce import clean_text
from apisec.domain.errors import ApisecError, ProviderError, ValidationFailed
from apisec.domain.networks import IPAddress, always_blocked_category, unwrap

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_LOCAL_NAMES = {"localhost", "host.docker.internal"}
_BAD_HOST = re.compile(r"[\x00-\x20\x7f%\\^`{|}<>\"]")
AUTH_HEADERS = ("authorization", "x-api-key", "api-key")


def _count(value: Any) -> int | None:
    """A token count a reply gave, if it is one the database can hold."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**31 else None


@dataclass(frozen=True)
class ProviderSpec:
    key: str
    kind: str
    model: str
    base_url: str = ""
    api_key: str = field(default="", repr=False)
    timeout: float = 60.0
    options: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict, repr=False)  # extra gateway headers, resolved from the environment
    proxy: str = ""  # outbound proxy URL for remote providers in container deployments


@dataclass(frozen=True)
class Completion:
    text: str
    model: str
    # None: the provider did not report usage. Never guessed.
    input_tokens: int | None = None
    output_tokens: int | None = None
    # Cost the provider itself reported for this call (e.g. OpenRouter usage accounting), in USD.
    provider_cost_usd: float | None = None

    def __post_init__(self) -> None:
        # All of it comes from the provider's reply and goes on record: an odd value must not make the call unrecordable.
        cost = self.provider_cost_usd
        usable = isinstance(cost, (int, float)) and not isinstance(cost, bool) and math.isfinite(cost) and cost >= 0
        for name, value in (("model", clean_text(self.model)[:200]), ("input_tokens", _count(self.input_tokens)),
                            ("output_tokens", _count(self.output_tokens)), ("provider_cost_usd", cost if usable else None)):  # fmt: skip
            object.__setattr__(self, name, value)


@dataclass(frozen=True)
class ModelInfo:
    """What a provider's own API says about one model. None means it did not say: never a guess."""

    id: str
    context_window: int | None = None
    max_output_tokens: int | None = None
    structured_output: bool | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", clean_text(self.id)[:200])
        for name in ("context_window", "max_output_tokens"):
            object.__setattr__(self, name, _count(getattr(self, name)) or None)
        if not isinstance(self.structured_output, bool):
            object.__setattr__(self, "structured_output", None)


@dataclass(frozen=True)
class Embeddings:
    vectors: list[list[float]]
    model: str
    input_tokens: int | None = None


def provider_error(message: str, *, retryable: bool = False, status: int | None = None) -> ProviderError:
    return ProviderError(message, retryable=retryable, status=status)


def proxy_failed(key: str, answer: str) -> ProviderError:
    """What the outbound proxy's answer to CONNECT means. `answer` is its status line without the protocol version."""
    if not answer.startswith("403"):  # allowed, but the proxy could not reach the host just now
        return provider_error(f"{key}: the outbound proxy could not reach the provider", retryable=True)
    # Not retryable: the allow-list will not have changed a moment later.
    return provider_error(
        f"{key}: the outbound proxy did not connect to this host; an administrator can allow it in APISEC_OUTBOUND_ALLOW_HOSTS"
    )


async def guarded[T](key: str, call: Awaitable[T]) -> T:
    """Await one provider call. A reply of an unforeseen shape is that provider's failure, not a crash of the task."""
    try:
        return await call
    except ApisecError:
        raise
    except Exception as exc:
        # The type only: the message could quote the prompt or the reply.
        raise provider_error(f"{key}: the reply was not understood ({type(exc).__name__})") from None


# Ranges whose last 32 bits are an IPv4 address that a translator or an old stack connects to.
_EMBEDS_IPV4 = [ipaddress.IPv6Network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "::/96", "::ffff:0:0:0/96")]


def refused_address(ip: IPAddress) -> bool:
    """Metadata, link-local and other never-valid destinations, including IPv6 forms that carry an IPv4 address."""
    forms: list[IPAddress] = [unwrap(ip)]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.sixtofour:
            forms.append(ip.sixtofour)
        if ip.teredo:
            forms.extend(ip.teredo)
        if any(ip in net for net in _EMBEDS_IPV4):
            forms.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return any(always_blocked_category(f) or f.is_link_local or f.is_multicast or f.is_unspecified for f in forms)


class CheckedBackend:
    """Network backend that dials only an address it has just checked.

    Checking a name first and letting the HTTP library resolve it again would leave a gap in which the
    answer can change. TLS still verifies the original host name. Private addresses are allowed: that
    is where self-hosted gateways live, and only an installation administrator can configure one.
    """

    def __init__(self, inner: Any, key: str) -> None:
        self._inner, self._key = inner, key

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout if timeout is not None else None  # for the look-up and all addresses together
        try:
            found = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout)
        except (OSError, UnicodeError):  # a TimeoutError is an OSError
            raise provider_error(f"{self._key}: cannot resolve the provider's host name", retryable=True) from None
        addresses = list(dict.fromkeys(str(address[0]) for *_, address in found))
        if not addresses or any(refused_address(ipaddress.ip_address(a.split("%")[0])) for a in addresses):
            raise provider_error(f"{self._key}: the provider's host name resolves to a refused address")
        for i, address in enumerate(addresses):
            # Each address gets a share, so one that never answers does not use up the time for the next.
            share = max((end - loop.time()) / (len(addresses) - i), 0.01) if end is not None else None
            try:
                return await self._inner.connect_tcp(address, port, timeout=share, **kwargs)
            except Exception:
                if i == len(addresses) - 1:
                    raise
        raise AssertionError("unreachable")

    async def connect_unix_socket(self, *_: Any, **__: Any) -> Any:
        raise provider_error(f"{self._key}: unix sockets are not used")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def check_connections[T](transport: T, key: str) -> T:
    """Put CheckedBackend under an httpx (or httpx2) transport."""
    pool = transport._pool  # type: ignore[attr-defined]  # neither library offers a public way in
    pool._network_backend = CheckedBackend(pool._network_backend, key)
    return transport


async def cap_response(response: Any, key: str) -> None:
    """Response hook for a client that reads the whole body itself: stop reading at the limit, counted after decompression."""
    content = bytearray()
    async for chunk in response.aiter_bytes():
        content += chunk
        if len(content) > MAX_RESPONSE_BYTES:
            raise provider_error(f"{key}: response too large")
    response._content = bytes(content)  # what aread() returns from here on


_FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n?```\s*$", re.S)


def strip_fence(text: str) -> str:
    """Models asked for JSON in the prompt often wrap it in one Markdown fence."""
    fenced = _FENCE.match(text)
    return fenced.group(1) if fenced else text


def is_local_url(url: str) -> bool:
    """True for a model server on this host or a private network (reached directly, never via the outbound proxy)."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host in _LOCAL_NAMES or ("." not in host and ":" not in host):  # single-label names: compose/k8s service names
        return bool(host)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def check_base_url(url: str, *, allow_http: bool = False) -> str:
    """Operator-supplied provider URL: https, or http only to a local model server.

    Link-local addresses (cloud metadata) are never accepted.
    """
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        _ = parts.port, host.encode("idna")  # out-of-range ports and malformed names raise here
        if _BAD_HOST.search(host) or any(ord(c) < 33 for c in url):
            raise ValueError("illegal character")
    except ValueError:
        raise ValidationFailed("provider base_url is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password or parts.query or parts.fragment:
        raise ValidationFailed("provider base_url must be a plain http(s) URL without credentials or query")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    # Single-label names are container/cluster service names (e.g. http://ollama:11434).
    local = host in _LOCAL_NAMES or (ip is None and "." not in host)
    if ip is not None:
        if refused_address(ip) or ip.is_reserved:
            raise ValidationFailed("provider base_url points at a refused address range")
        local = ip.is_loopback or ip.is_private
    if parts.scheme == "http" and not (local or allow_http):
        raise ValidationFailed("provider base_url must use https unless it is a local model server")
    return url.rstrip("/")


class Provider(ABC):
    kind = ""
    title = ""
    default_base_url = ""
    requires_key = True
    key_env_hint = ""  # conventional variable name, offered as a default in the dashboard
    # How this API is asked for JSON: json_schema (enforced by the server), json_object (valid JSON,
    # any shape) or prompt (instructions only). Output is validated by the caller in every case.
    structured_output = "json_schema"
    # Path endings people paste as part of a base URL; the adapter adds its own.
    endpoint_suffixes: tuple[str, ...] = ()
    streaming = True  # the API can stream; APIsec itself waits for complete, validated output
    embeddings = False

    @classmethod
    def normalize_base_url(cls, url: str) -> str:
        url = url.strip().rstrip("/")
        for suffix in cls.endpoint_suffixes:
            url = url.removesuffix(suffix)
        return url.rstrip("/")

    def __init__(self, spec: ProviderSpec, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.spec = spec
        self.transport = transport

    @abstractmethod
    async def complete(self, *, system: str, user: str, schema: dict[str, Any], max_tokens: int) -> Completion:
        """Return the model's text for one request. Raises ProviderError."""

    @abstractmethod
    async def health(self) -> dict[str, Any]:
        """Cheap reachability/credential check. Raises ProviderError."""

    async def models(self) -> list[ModelInfo]:
        """Models the provider lists for this credential. Raises ProviderError."""
        raise provider_error(f"{self.spec.key}: this provider has no model listing")

    async def model_info(self) -> ModelInfo | None:
        """Details of the configured model, when the provider publishes them."""
        return next((i for i in await self.models() if i.id == self.spec.model), None)

    async def embed(self, texts: list[str], model: str) -> Embeddings:
        raise provider_error(f"{self.spec.key}: {self.kind} has no embeddings API")

    # -- shared HTTP plumbing for the non-SDK providers -----------------------------------------
    def _headers(self) -> dict[str, str]:
        key, name = self.spec.api_key, self.spec.options.get("auth_header", "authorization")
        auth = {"Authorization": f"Bearer {key}"} if name == "authorization" else {name: key}
        return {**self.spec.headers, **(auth if key else {})}

    def _client(self) -> httpx.AsyncClient:
        transport = self.transport
        if transport is None and not self.spec.proxy:  # through the outbound proxy, the proxy decides
            transport = check_connections(httpx.AsyncHTTPTransport(trust_env=False), self.spec.key)
        return httpx.AsyncClient(base_url=self.spec.base_url, timeout=self.spec.timeout, follow_redirects=False, trust_env=False,
                                 transport=transport, headers=self._headers(), proxy=None if transport else self.spec.proxy)  # fmt: skip

    async def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        content = bytearray()
        try:
            async with self._client() as client, client.stream(method, path, json=body) as resp:
                if resp.status_code < 400:
                    async for chunk in resp.aiter_bytes():
                        content += chunk
                        if len(content) > MAX_RESPONSE_BYTES:  # stop reading, not only stop using
                            raise provider_error(f"{self.spec.key}: response too large")
        except httpx.TimeoutException:
            raise provider_error(f"{self.spec.key}: request timed out", retryable=True) from None
        except httpx.ProxyError as exc:
            raise proxy_failed(self.spec.key, str(exc)) from None
        except httpx.HTTPError as exc:
            raise provider_error(f"{self.spec.key}: connection failed ({type(exc).__name__})", retryable=True) from None
        if resp.status_code >= 400:
            # The body may echo the prompt; report the status only.
            raise provider_error(f"{self.spec.key}: HTTP {resp.status_code}", retryable=resp.status_code in (408, 429) or resp.status_code >= 500,
                                 status=resp.status_code)  # fmt: skip
        try:
            data = json.loads(content)
        except ValueError:
            raise provider_error(f"{self.spec.key}: response is not JSON") from None
        if not isinstance(data, dict):
            raise provider_error(f"{self.spec.key}: unexpected response shape")
        return data


async def listing_health(provider: Provider) -> dict[str, Any]:
    """Health from the model list. Gateways need not have one, so its absence is not a failure, but it proves less."""
    try:
        ids = [i.id for i in await provider.models()]
    except ProviderError as exc:
        if exc.details.get("status") not in (404, 405, 501):
            raise
        return {"ok": True, "model": provider.spec.model, "model_listed": None,
                "note": "reachable, but it has no model list, so neither the key nor the model was checked; run a test request"}  # fmt: skip
    return {"ok": True, "model": provider.spec.model, "model_listed": provider.spec.model in ids if ids else None}
