"""Outbound proxy service for container deployments.

The API holds the secrets and the database connection, so it gets no route to the outside world.
Research ingestion and remote AI providers still need to reach a few public services. This process
is the only way out for them: a CONNECT proxy that

* tunnels only to an explicit list of hostnames, on port 443 only;
* resolves the name itself and refuses loopback, private, link-local and metadata addresses,
  so a DNS answer cannot redirect a tunnel inwards;
* holds no secrets, no database access and no volumes;
* logs every allowed and refused destination (host and port only).

    APISEC_OUTBOUND_ALLOW_HOSTS=api.github.com,api.anthropic.com  apisec-outbound
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal

from apisec.domain.errors import ValidationFailed
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.limits import Budget, Limits
from apisec.infrastructure.net.proxy import ScopeProxy

log = logging.getLogger("apisec.outbound")
DEFAULT_HOSTS = "api.github.com,api.anthropic.com"


def allowed_hosts(value: str | None = None) -> tuple[str, ...]:
    raw = os.environ.get("APISEC_OUTBOUND_ALLOW_HOSTS", DEFAULT_HOSTS) if value is None else value
    hosts = tuple(dict.fromkeys(h.strip().lower() for h in raw.split(",") if h.strip()))
    for h in hosts:
        if "*" in h or "/" in h or ":" in h or h.replace(".", "").isdigit():
            raise ValidationFailed(f"outbound allow-list entries must be exact hostnames, got {h!r}")
    return hosts


def outbound_policy(hosts: tuple[str, ...]) -> ScopePolicy:
    """Exact hostnames on 443. No private-range allowance, so address checks refuse anything internal."""
    return ScopePolicy(rules=tuple(make_rule("include", "domain", h, ports=[443]) for h in hosts))


def make_proxy(hosts: tuple[str, ...], resolver: object | None = None) -> ScopeProxy:
    limits = Limits(global_rps=20, global_concurrency=32, connect_timeout=10, read_timeout=30, total_timeout=150)
    proxy = ScopeProxy(outbound_policy(hosts), limits, budget=Budget(limit=2**62), resolver=resolver, purpose="outbound")  # type: ignore[arg-type]
    proxy.on_allow = lambda method, host, port: log.info("allowed", extra={"method": method, "host": host, "port": port})
    proxy.on_deny = lambda target, reason: log.warning("refused", extra={"target": target, "reason": reason})
    return proxy


async def serve(listen: str, hosts: tuple[str, ...]) -> None:
    lhost, _, lport = listen.rpartition(":")
    proxy = make_proxy(hosts)
    await proxy.start(host=lhost or "0.0.0.0", port=int(lport))  # noqa: S104 - container-internal bind
    log.info("outbound proxy started", extra={"listen": listen, "allow_hosts": list(hosts)})
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    await proxy.stop()


def main() -> None:
    from apisec.infrastructure import observability as obs

    obs.configure_logging(os.environ.get("APISEC_LOG_LEVEL", "INFO"), True)
    asyncio.run(serve(os.environ.get("APISEC_OUTBOUND_LISTEN", "0.0.0.0:3128"), allowed_hosts()))  # noqa: S104
