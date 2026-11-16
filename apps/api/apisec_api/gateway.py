"""Minimal TCP gateway for container deployments.

Docker can only publish a port from a container that sits on a routable network, and a routable
network is also a way out. So the API is kept on the internal network only, and this process -
which holds no secrets and no database access - is the one thing that listens on the published
port and forwards bytes to the API.

    APISEC_GATEWAY_UPSTREAM=api:8000  APISEC_GATEWAY_LISTEN=0.0.0.0:8000  apisec-gateway
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


async def serve(listen: str, upstream: str, max_connections: int = 512) -> None:
    lhost, _, lport = listen.rpartition(":")
    uhost, _, uport = upstream.rpartition(":")
    sem = asyncio.Semaphore(max_connections)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async with sem:
            try:
                up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(uhost, int(uport)), 10)
            except (OSError, TimeoutError):
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                with contextlib.suppress(Exception):
                    await writer.drain()
                writer.close()
                return
            await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    server = await asyncio.start_server(handle, lhost or "0.0.0.0", int(lport))  # noqa: S104 - container-internal bind
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


def main() -> None:
    asyncio.run(serve(os.environ.get("APISEC_GATEWAY_LISTEN", "0.0.0.0:8000"), os.environ.get("APISEC_GATEWAY_UPSTREAM", "api:8000")))  # noqa: S104
