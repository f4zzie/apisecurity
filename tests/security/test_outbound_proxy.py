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


def test_env_references_cannot_name_apisec_secrets(db, project, monkeypatch):
    """A project admin chooses both the variable and the target it is sent to."""
    from apisec.application import services as svc
    from apisec.infrastructure.crypto import resolve_secret

    monkeypatch.setenv("APISEC_SECRET_KEY_COPY", "x")
    for ref in ("env:APISEC_SECRET_KEY", "env:APISEC_DATABASE_URL", "env:Apisec_Secret_Key_Copy"):
        with db.session_scope() as s, pytest.raises(ValidationFailed, match="APISEC_"):
            svc.add_auth_context(s, svc.get_project(s, project), "user_a", ref)
        with pytest.raises(ValidationFailed, match="APISEC_"):  # rows stored before this rule existed
            resolve_secret(ref, "")


# ---- a project's identity and the installation's own credentials ------------------------------
def test_project_identity_cannot_name_a_variable_the_installation_uses(db, project, monkeypatch):
    from apisec.ai import service as ai
    from apisec.application import services as svc
    from apisec.intelligence import service as research

    with db.session_scope() as s:
        ai.set_provider(s, "t", "gw", kind="openai_compatible", model="m", base_url="https://ai.example.test/v1", key_env="GW_KEY",
                        enabled=False, config={"headers_env": {"X-Team": "GW_TEAM"}})  # fmt: skip
        research.configure_source(s, "github-advisories", "t", config={"token_env": "MY_GH"})
        s.flush()
        p = svc.get_project(s, project)
        for name in ("GW_KEY", "GW_TEAM", "MY_GH", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN"):
            with pytest.raises(ValidationFailed, match=f"{name} holds a credential of this installation"):
                svc.add_auth_context(s, p, "user_a", f"env:{name}")
        assert svc.add_auth_context(s, p, "user_a", "env:LAB_USER_A").secret_ref == "env:LAB_USER_A"


@pytest.mark.parametrize("cause", ["claimed by a provider", "not set"])
def test_scan_with_an_unusable_identity_fails_and_says_why(db, lab, monkeypatch, cause):
    """Neither retried in silence nor run without the identity."""
    from apisec.ai import service as ai
    from apisec.application import services as svc
    from apisec.engine.worker import process_one
    from apisec.infrastructure.db import models as m
    from apisec.infrastructure.queue import get_queue
    from tests.e2e_helpers import lab_project

    pid = lab_project(db, lab)
    monkeypatch.setenv("LAB_USER_A", "secret-of-user-a")
    with db.session_scope() as s:
        p = svc.get_project(s, pid)
        svc.add_auth_context(s, p, "user_a", "env:LAB_USER_A")
        scan = svc.plan_scan(s, p, "authenticated", adapters={"disabled": ["crtsh"]})
        svc.enqueue_scan(s, scan)
        scan_id = scan.id
        if cause == "not set":
            monkeypatch.delenv("LAB_USER_A")
        else:  # after the identity was saved and the scan was planned
            ai.set_provider(s, "t", "gw", kind="openai_compatible", model="m", base_url="https://ai.example.test/v1", key_env="LAB_USER_A")
    assert process_one(0.2) and get_queue().depth() == 0  # one attempt, not a loop
    with db.session_scope() as s:
        found = svc.get_scan(s, scan_id)
        assert (
            found.status == "failed"
            and found.finished_at
            and "identity user_a cannot be used" in found.error
            and "LAB_USER_A" in found.error
        )
        assert "secret-of-user-a" not in found.error
        assert [a.action for a in s.query(m.AuditEvent).filter_by(resource_id=str(scan_id)).order_by(m.AuditEvent.created_at)][
            -1
        ] == "scan.failed"
        svc.resume_scan(s, found)  # can be started again once it is put right
    assert lab.state["requests"] == 0


# ---- AI connections: the address that was checked is the one that is dialled --------------------
def test_metadata_addresses_are_refused_in_every_ipv6_disguise():
    import ipaddress

    from apisec.ai.providers.base import refused_address

    def embedded(prefix, v4, shift=0):
        return ipaddress.IPv6Address(int(ipaddress.IPv6Address(prefix)) | int(ipaddress.IPv4Address(v4)) << shift)

    for v4 in ("169.254.169.254", "168.63.129.16", "100.100.100.200", "169.254.1.1"):
        forms = [ipaddress.IPv4Address(v4), embedded("::ffff:0:0", v4), embedded("64:ff9b::", v4), embedded("64:ff9b:1::", v4),
                 embedded("2002::", v4, 80), embedded("::", v4), embedded("::ffff:0:0:0", v4),
                 ipaddress.IPv6Address((0x20010000 << 96) | (0xFFFFFFFF ^ int(ipaddress.IPv4Address(v4))))]  # fmt: skip
        for ip in forms:
            assert refused_address(ip), ip
            with pytest.raises(ValidationFailed):
                check_base_url(f"https://[{ip}]/v1" if ip.version == 6 else f"https://{ip}/v1")
    for bad in ("fd00:ec2::254", "fe80::1", "ff02::1", "::", "0.0.0.0", "224.0.0.1"):
        assert refused_address(ipaddress.ip_address(bad)), bad
    for ok in ("8.8.8.8", "10.0.0.5", "127.0.0.1", "::1", "fd12::1", "2606:4700::1111", "64:ff9b::808:808", "2002:808:808::1"):
        assert not refused_address(ipaddress.ip_address(ok)), ok


def _certificate(tmp_path, name):
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False).sign(key, hashes.SHA256()))  # fmt: skip
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    return server, ssl.create_default_context(cafile=str(tmp_path / "cert.pem"))


@pytest.fixture(params=["httpx", "httpx2"])
def http_lib(request):
    return pytest.importorskip(request.param)


def fake_dns(monkeypatch, *answers):
    """Each look-up of a name takes the next answer; the last one stays."""
    real, asked = asyncio.base_events.BaseEventLoop.getaddrinfo, []

    async def resolve(self, host, port, **kw):
        if not str(host).endswith(".test"):
            return await real(self, host, port, **kw)
        asked.append(host)
        return [(2, 1, 6, "", (a, port)) for a in answers[min(len(asked), len(answers)) - 1]]

    monkeypatch.setattr(asyncio.base_events.BaseEventLoop, "getaddrinfo", resolve)
    return asked


def test_the_checked_address_is_dialled_and_tls_still_verifies_the_name(monkeypatch, tmp_path, http_lib):
    from apisec.ai.providers.base import check_connections

    server_tls, client_tls = _certificate(tmp_path, "models.example.test")
    dialled, sni = [], []
    server_tls.sni_callback = lambda sock, name, ctx: sni.append(name)

    async def answer(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def go():
        server = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=server_tls)
        port = server.sockets[0].getsockname()[1]
        transport = check_connections(http_lib.AsyncHTTPTransport(verify=client_tls, trust_env=False), "p")
        backend = transport._pool._network_backend
        real = backend._inner.connect_tcp

        async def spy(host, port, **kw):
            dialled.append(host)
            return await real(host, port, **kw)

        backend._inner.connect_tcp = spy
        async with server, http_lib.AsyncClient(transport=transport, trust_env=False) as client:
            first = await client.get(f"https://models.example.test:{port}/")
            with pytest.raises(http_lib.ConnectError, match=r"(?i)hostname mismatch"):
                await client.get(f"https://other.example.test:{port}/")
            return first.status_code

    # A second look-up would answer with the metadata address: it must not be made for the same connection.
    asked = fake_dns(monkeypatch, ["127.0.0.1"], ["127.0.0.1"], ["169.254.169.254"])
    assert asyncio.run(go()) == 200
    assert dialled == ["127.0.0.1"] * 2 and asked == ["models.example.test", "other.example.test"] and sni == asked


@pytest.mark.parametrize("kind", ["openai_compatible", "anthropic", "anthropic_compatible"])
def test_any_refused_answer_stops_the_connection_for_both_http_libraries(monkeypatch, kind):
    from apisec.ai.providers import PROVIDER_KINDS, ProviderSpec
    from apisec.domain.errors import ProviderError

    if kind != "openai_compatible":
        pytest.importorskip("anthropic")
    opened = []

    async def no_connections(self, *a, **kw):
        opened.append(a)
        raise OSError("no network in tests")

    monkeypatch.setattr(asyncio.base_events.BaseEventLoop, "create_connection", no_connections)
    p = PROVIDER_KINDS[kind](ProviderSpec(key="p", kind=kind, model="m", api_key="k", base_url="https://rebind.example.test"))
    for answers in (["169.254.169.254"], ["93.184.216.34", "169.254.169.254"], ["64:ff9b::a9fe:a9fe"], ["2002:a9fe:a9fe::1"]):
        fake_dns(monkeypatch, answers)
        with pytest.raises(ProviderError, match="refused address") as e:
            asyncio.run(p.complete(system="s", user="u", schema={"type": "object"}, max_tokens=5))
        assert not e.value.details.get("retryable") and opened == []


def test_an_address_that_never_answers_leaves_time_for_the_next(monkeypatch):
    from apisec.ai.providers.base import CheckedBackend

    tried = []

    class Inner:
        async def connect_tcp(self, host, port, timeout=None, **kw):
            tried.append((host, timeout))
            if host == "192.0.2.1":
                await asyncio.sleep(timeout)
                raise TimeoutError
            return "stream"

    fake_dns(monkeypatch, ["192.0.2.1", "192.0.2.2"])
    assert asyncio.run(CheckedBackend(Inner(), "p").connect_tcp("two.example.test", 443, timeout=0.4)) == "stream"
    assert [h for h, _ in tried] == ["192.0.2.1", "192.0.2.2"] and tried[0][1] <= 0.21 and tried[1][1] <= 0.25


@pytest.mark.parametrize(("status", "expected", "calls"), [
    ("403 Forbidden", "APISEC_OUTBOUND_ALLOW_HOSTS", 1), ("502 Bad Gateway", "could not reach the provider", 2),
])  # fmt: skip
@pytest.mark.parametrize("kind", ["openai_compatible", "anthropic"])
def test_proxy_refusal_names_the_setting_and_is_not_retried(db, monkeypatch, kind, status, expected, calls):
    from apisec.ai import service as ai
    from apisec.config import settings as settings_mod

    if kind == "anthropic":
        pytest.importorskip("anthropic")
    asked = []

    async def refuse(reader, writer):
        asked.append((await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")[0])
        writer.write(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    async def go():
        server = await asyncio.start_server(refuse, "127.0.0.1", 0)
        monkeypatch.setenv("APISEC_OUTBOUND_PROXY", f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}")
        settings_mod.reset_settings_cache()
        async with server:
            with db.session_scope() as s:
                ai.set_provider(s, "t", "p", kind=kind, model="m", base_url="https://models.example.test", key_env="K")
                return await ai.run_task(s, "research_extraction", "t", project=None, payload={}, context_refs=[], check=lambda o: [])

    monkeypatch.setenv("K", "v")
    result = asyncio.run(go())
    assert not result.ok and len(result.attempts) == len(asked) == calls and all(expected in a["error"] for a in result.attempts)
    assert asked[0].startswith(b"CONNECT models.example.test:443")
