"""httpx transport whose sockets are opened only to addresses the scope policy approved.

Validation happens inside connect_tcp, on the exact address that is then dialled, so there is no
gap between "checked" and "connected" for DNS rebinding to exploit. TLS still verifies the
certificate against the original hostname.
"""

from __future__ import annotations

import ssl
import typing
from collections.abc import AsyncIterator

import httpcore
import httpx
from httpcore._backends.auto import AutoBackend

from apisec.domain.scope import ScopePolicy
from apisec.infrastructure.net.resolver import Resolver, ScopeBlocked, SystemResolver, resolve_and_check


class ScopedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, policy: ScopePolicy, resolver: Resolver | None = None, upstream_proxy: tuple[str, int] | None = None) -> None:
        self._policy = policy
        self._resolver = resolver or SystemResolver()
        self._inner = AutoBackend()
        self._upstream = upstream_proxy
        self.last_ip: dict[str, str] = {}

    async def _via_proxy(self, host: str, port: int, timeout: float | None) -> httpcore.AsyncNetworkStream:
        """Tunnel through the outbound proxy service (public data services only, never targets).

        The hostname was already checked against this broker's policy; the proxy applies its own
        allow-list and performs the address check on the name it resolves, so this process needs
        neither DNS nor a route to the outside.
        """
        assert self._upstream is not None
        if not host or any(c in host for c in "\r\n \t/"):
            raise ScopeBlocked(host, _refused("invalid_host"))
        try:
            stream = await self._inner.connect_tcp(self._upstream[0], self._upstream[1], timeout=timeout)
        except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
            raise httpcore.ConnectError(f"outbound proxy unreachable: {exc}") from exc
        try:
            await stream.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode(), timeout=timeout)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = await stream.read(4096, timeout=timeout)
                if not chunk or len(buf) > 16384:
                    raise httpcore.ConnectError("outbound proxy closed the connection")
                buf += chunk
        except BaseException:
            await stream.aclose()
            raise
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        status = head[0].split(" ")[1] if len(head[0].split(" ")) > 1 else ""
        if status != "200":
            await stream.aclose()
            reason = next((h.split(":", 1)[1].strip() for h in head[1:] if h.lower().startswith("x-apisec-blocked:")), "")
            from apisec.domain.scope import ScopeDecision

            raise ScopeBlocked(host, ScopeDecision(False, reason or "outbound_proxy_refused", detail=f"proxy answered {status}"))
        self.last_ip[host] = "via-outbound-proxy"
        return stream

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if self._upstream is not None:
            return await self._via_proxy(host, port, timeout)
        addrs = await resolve_and_check(self._resolver, self._policy, host, port)
        last_exc: Exception | None = None
        for addr in addrs:
            try:
                stream = await self._inner.connect_tcp(
                    addr, port, timeout=timeout, local_address=local_address, socket_options=socket_options
                )
                self.last_ip[host] = addr
                return stream
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_exc = exc
        raise httpcore.ConnectError(str(last_exc)) from last_exc

    async def connect_unix_socket(self, *args: typing.Any, **kwargs: typing.Any) -> httpcore.AsyncNetworkStream:
        raise ScopeBlocked("unix-socket", _refused("unix_socket_not_allowed"))

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _refused(reason: str):  # type: ignore[no-untyped-def]
    from apisec.domain.scope import ScopeDecision

    return ScopeDecision(False, reason)


class _Stream(httpx.AsyncByteStream):
    def __init__(self, stream: typing.AsyncIterable[bytes]) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for part in self._stream:
            yield part

    async def aclose(self) -> None:
        if hasattr(self._stream, "aclose"):
            await self._stream.aclose()


class ScopedTransport(httpx.AsyncBaseTransport):
    def __init__(
        self,
        policy: ScopePolicy,
        resolver: Resolver | None = None,
        verify: bool | ssl.SSLContext = True,
        max_connections: int = 50,
        upstream_proxy: tuple[str, int] | None = None,
    ) -> None:
        self.backend = ScopedBackend(policy, resolver, upstream_proxy)
        if isinstance(verify, ssl.SSLContext):
            ctx = verify
        else:
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ctx,
            max_connections=max_connections,
            max_keepalive_connections=20,
            keepalive_expiry=15.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=self.backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        resp = await self._pool.handle_async_request(req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_Stream(typing.cast(typing.AsyncIterable[bytes], resp.stream)),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()
