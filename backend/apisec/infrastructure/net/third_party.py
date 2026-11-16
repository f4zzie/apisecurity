"""Egress to public data services (certificate logs, advisory APIs). Never used for targets.

It is the same broker with a different policy: an allow-list of service hostnames on 443. All
protections (address checks, redirect checks, size caps, rate limits) therefore apply here too.
"""

from __future__ import annotations

from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.broker import RequestBroker
from apisec.infrastructure.net.limits import CancelToken, Limits
from apisec.infrastructure.net.transport import ScopedTransport

THIRD_PARTY_HOSTS = (
    "crt.sh",
    "api.github.com",
    "raw.githubusercontent.com",
    "hackerone.com",
    "api.hackerone.com",
    "bugcrowd.com",
    "owasp.org",
    "web.archive.org",
)


def third_party_policy(extra_hosts: tuple[str, ...] = ()) -> ScopePolicy:
    hosts = dict.fromkeys((*THIRD_PARTY_HOSTS, *extra_hosts))
    return ScopePolicy(rules=tuple(make_rule("include", "domain", h, ports=[443]) for h in hosts))


def third_party_broker(cancel: CancelToken | None = None, extra_hosts: tuple[str, ...] = (), limits: Limits | None = None) -> RequestBroker:
    lim = limits or Limits(
        global_rps=2, per_host_rps=1, global_concurrency=2, per_host_concurrency=1, total_requests=500,
        max_response_bytes=10 * 1024 * 1024, read_timeout=30, total_timeout=60, max_retry_after=60,
    )  # fmt: skip
    policy = third_party_policy(extra_hosts)
    upstream = outbound_proxy_address()
    transport = ScopedTransport(policy, upstream_proxy=upstream) if upstream else None
    return RequestBroker(policy, lim, cancel=cancel, transport=transport)


def outbound_proxy_address() -> tuple[str, int] | None:
    """(host, port) of the configured outbound proxy, or None for direct connections."""
    from urllib.parse import urlsplit

    from apisec.config.settings import get_settings
    from apisec.domain.errors import ValidationFailed

    url = get_settings().outbound_proxy.strip()
    if not url:
        return None
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        host = port = None
    if parts.scheme != "http" or not host or not port or parts.path not in ("", "/") or parts.username:
        raise ValidationFailed("APISEC_OUTBOUND_PROXY must look like http://host:port")
    return host, port
