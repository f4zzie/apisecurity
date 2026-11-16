"""Outbound proxy: the API's only way out in container deployments. Allow-list, 443 only, no internal addresses."""

import asyncio

import pytest

from apisec.ai.providers.base import check_base_url, is_local_url
from apisec.domain.errors import ScopeViolation, ValidationFailed
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net import outbound
from apisec.infrastructure.net.broker import RequestBroker
from apisec.infrastructure.net.limits import Limits
from apisec.infrastructure.net.proxy import ScopeProxy
from apisec.infrastructure.net.third_party import outbound_proxy_address, third_party_broker
from apisec.infrastructure.net.transport import ScopedTransport


class Resolver:
    def __init__(self, table):
        self.table = table

    async def resolve(self, host, port):
        return self.table[host]


async def raw(port, request: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(request)
    data = await asyncio.wait_for(r.read(4096), 5)
    w.close()
    return data


def test_allow_list_parsing():
    assert outbound.allowed_hosts(" API.GitHub.com, api.anthropic.com ,,api.github.com") == ("api.github.com", "api.anthropic.com")
    for bad in ("*.github.com", "10.0.0.1", "api.github.com:443", "https://api.github.com", "*"):
        with pytest.raises(ValidationFailed):
            outbound.allowed_hosts(bad)


def test_outbound_proxy_refuses_everything_off_the_allow_list_and_internal_addresses():
    # DNS for an allowed name pointing inwards (rebinding, split horizon) must not open a tunnel.
    resolver = Resolver({"api.allowed.test": ["93.184.216.34", "10.0.0.5"], "meta.allowed.test": ["169.254.169.254"],
                         "loop.allowed.test": ["127.0.0.1"], "v6.allowed.test": ["::1"], "mapped.allowed.test": ["::ffff:10.0.0.1"]})  # fmt: skip
    hosts = tuple(resolver.table)
    events = []

    async def go():
        proxy = outbound.make_proxy(hosts, resolver)
        proxy.on_deny = lambda target, reason: events.append((target, reason))
        await proxy.start()
        try:
            out = {}
            for target in ("evil.example:443", "api.allowed.test:80", "api.allowed.test:22", "169.254.169.254:443", "127.0.0.1:443",
                           "postgres:5432", "api.allowed.test.evil.example:443", *[f"{h}:443" for h in hosts]):  # fmt: skip
                out[target] = await raw(proxy.port, f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            out["plain"] = await raw(proxy.port, b"GET http://api.allowed.test/ HTTP/1.1\r\nHost: api.allowed.test\r\n\r\n")
            out["plain443"] = await raw(proxy.port, b"GET http://api.allowed.test:443/ HTTP/1.1\r\nHost: api.allowed.test\r\n\r\n")
            return out, proxy.allowed_count
        finally:
            await proxy.stop()

    out, allowed = asyncio.run(go())
    assert allowed == 0
    for target, reply in out.items():
        assert reply.startswith(b"HTTP/1.1 403") and b"X-Apisec-Blocked" in reply, (target, reply[:80])
    assert len(events) == len(out)


def test_broker_tunnels_through_the_proxy_and_reports_its_refusals(lab, lab_policy):
    """Client side: the API's broker reaches a service only through the proxy, and a proxy refusal is a scope violation."""
    other = ScopePolicy(rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[1], id="x"),), allow_private_cidrs=("127.0.0.1/32",))

    async def go(proxy_policy):
        async with ScopeProxy(proxy_policy, Limits(global_rps=500)) as proxy:
            transport = ScopedTransport(lab_policy, upstream_proxy=("127.0.0.1", proxy.port))
            async with RequestBroker(lab_policy, Limits(global_rps=500, max_retries=0), transport=transport) as broker:
                try:
                    r = await broker.get(lab.url + "/api/v1/health")
                    return r.status, r.json(), proxy.allowed_count
                except ScopeViolation as exc:
                    return exc.details["reason"], None, proxy.allowed_count

    assert asyncio.run(go(lab_policy)) == (200, {"status": "ok"}, 1)
    assert asyncio.run(go(other)) == ("port_not_allowed", None, 0)


def test_outbound_proxy_setting_is_validated_and_used(db, monkeypatch):
    from apisec.config import settings as settings_mod

    assert outbound_proxy_address() is None
    for bad in ("outbound:3128", "https://outbound:3128", "http://outbound", "http://u:p@outbound:3128", "http://outbound:3128/x"):
        monkeypatch.setenv("APISEC_OUTBOUND_PROXY", bad)
        settings_mod.reset_settings_cache()
        with pytest.raises(ValidationFailed):
            outbound_proxy_address()
    monkeypatch.setenv("APISEC_OUTBOUND_PROXY", "http://outbound:3128")
    settings_mod.reset_settings_cache()
    assert outbound_proxy_address() == ("outbound", 3128)
    broker = third_party_broker()
    assert broker._scoped.backend._upstream == ("outbound", 3128)
    asyncio.run(broker.aclose())
    # remote AI providers use the proxy; local model servers are reached directly
    from apisec.ai import service as ai

    monkeypatch.setenv("K", "v")
    with db.session_scope() as s:
        remote = ai.set_provider(s, "t", "remote", kind="openai_compatible", model="m", base_url="https://api.example.com/v1", key_env="K")
        local = ai.set_provider(s, "t", "local", kind="ollama", model="m", base_url="http://ollama:11434")
        claude = ai.set_provider(s, "t", "claude", kind="anthropic", key_env="K")
        assert (
            ai.build_provider(remote).spec.proxy == "http://outbound:3128"
            and ai.build_provider(claude).spec.proxy == "http://outbound:3128"
        )
        assert ai.build_provider(local).spec.proxy == ""
    assert is_local_url("http://127.0.0.1:1") and is_local_url("http://10.1.2.3") and is_local_url("http://ollama:11434")
    assert not is_local_url("https://api.openai.com/v1") and not is_local_url("https://8.8.8.8")
    with pytest.raises(ValidationFailed):
        check_base_url("http://models.example.com")
