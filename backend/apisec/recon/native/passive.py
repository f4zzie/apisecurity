from __future__ import annotations

import json
from collections.abc import AsyncIterator
from urllib.parse import quote

from apisec.domain.enums import Classification
from apisec.domain.errors import ApisecError
from apisec.domain.events import DiscoveryEvent
from apisec.infrastructure.net.resolver import SystemResolver
from apisec.infrastructure.net.third_party import third_party_broker
from apisec.recon.base import AdapterContext, Capabilities, NativeAdapter


class CertificateTransparencyAdapter(NativeAdapter):
    """Hostnames from public Certificate Transparency logs via crt.sh."""

    name = "crtsh"
    title = "Certificate Transparency (crt.sh)"
    homepage = "https://crt.sh"
    timeout = 120.0
    capabilities = Capabilities(
        stage="passive_discovery", network="third_party", produces=("host",), consumes="domains",
        default_classification=Classification.HISTORICAL,
    )  # fmt: skip

    def __init__(self, broker_factory=third_party_broker) -> None:  # type: ignore[no-untyped-def]
        self._factory = broker_factory

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        async with self._factory(cancel=ctx.cancel) as broker:
            for domain in ctx.domains[:25]:
                try:
                    resp = await broker.get(f"https://crt.sh/?q={quote('%.' + domain)}&output=json", purpose="crtsh")
                except ApisecError as exc:
                    ctx.notes.append(f"crtsh: {domain}: {exc.code}")
                    continue
                if resp.status != 200:
                    ctx.notes.append(f"crtsh: {domain}: HTTP {resp.status}")
                    continue
                for host, entry in parse_crtsh(resp.body, domain).items():
                    yield DiscoveryEvent(source=self.name, kind="host", classification=Classification.HISTORICAL,
                                         host=host, raw=entry)  # fmt: skip


def parse_crtsh(body: bytes, domain: str) -> dict[str, dict]:
    try:
        rows = json.loads(body)
    except ValueError:
        return {}
    out: dict[str, dict] = {}
    if not isinstance(rows, list):
        return out
    for row in rows[:50000]:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or " " in name or "@" in name:
                continue
            if name == domain or name.endswith("." + domain):
                out.setdefault(name, {"issuer": str(row.get("issuer_name", ""))[:200], "not_before": row.get("not_before")})
    return out


class DnsResolutionAdapter(NativeAdapter):
    """Resolves candidate hosts and records which addresses the scope policy would permit."""

    name = "dns"
    title = "DNS resolution"
    timeout = 120.0
    capabilities = Capabilities(
        stage="passive_discovery", network="third_party", produces=("host",), consumes="domains",
        default_classification=Classification.OBSERVED,
    )  # fmt: skip

    def __init__(self, resolver=None) -> None:  # type: ignore[no-untyped-def]
        self._resolver = resolver or SystemResolver()

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        hosts = list(dict.fromkeys(ctx.options.get("hosts") or ctx.domains))[:2000]
        for host in hosts:
            ctx.cancel.raise_if_cancelled()
            try:
                addrs = await self._resolver.resolve(host, 443)
            except OSError:
                yield DiscoveryEvent(source=self.name, kind="host", classification=Classification.OBSERVED, host=host,
                                     raw={"resolves": False})  # fmt: skip
                continue
            decisions = {a: ctx.policy.evaluate_ip(a) for a in addrs}
            yield DiscoveryEvent(
                source=self.name, kind="host", classification=Classification.OBSERVED, host=host,
                raw={"resolves": True, "ips": addrs,
                     "blocked_ips": {a: d.detail for a, d in decisions.items() if not d.allowed}},
            )  # fmt: skip
