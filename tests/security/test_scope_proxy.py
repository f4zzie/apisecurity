import asyncio

import httpx

from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits
from apisec.infrastructure.net.proxy import ScopeProxy

LIM = Limits(global_rps=500)


async def _client(proxy):
    return httpx.AsyncClient(proxy=proxy.url, trust_env=False, timeout=5)


def test_proxy_allows_in_scope_and_blocks_everything_else(lab, lab_policy):
    async def go():
        async with ScopeProxy(lab_policy, LIM) as p, await _client(p) as c:
            r = await c.get(lab.url + "/api/v1/health")
            assert r.status_code == 200 and r.json() == {"status": "ok"}
            for bad in (
                f"http://localhost:{lab.port}/",
                "http://169.254.169.254/",
                "http://example.com/",
                f"http://127.0.0.2:{lab.port}/",
                "http://127.0.0.1:1/",
            ):
                r = await c.get(bad)
                assert r.status_code == 403 and r.headers["x-apisec-blocked"]
            r = await c.post(lab.url + "/api/v1/login", json={})
            assert r.headers["x-apisec-blocked"] == "method_not_allowed"
            assert p.allowed_count == 1 and len(p.blocked) == 6

    asyncio.run(go())
    assert lab.state["requests"] == 1


def test_proxy_connect_tunnel_scope(lab, lab_policy):
    async def connect(p, target):
        r, w = await asyncio.open_connection("127.0.0.1", p.port)
        w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        line = await r.readline()
        if b"200" in line:
            await r.readline()
            w.write(b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = await r.read()
            w.close()
            return 200, data
        w.close()
        return int(line.split()[1]), b""

    async def go():
        async with ScopeProxy(lab_policy, LIM) as p:
            status, data = await connect(p, f"127.0.0.1:{lab.port}")
            assert status == 200 and b'"status":"ok"' in data
            for bad in ("169.254.169.254:80", "example.com:443", f"localhost:{lab.port}", "127.0.0.1:22", "[::1]:80"):
                assert (await connect(p, bad))[0] == 403

    asyncio.run(go())


def test_proxy_blocks_rebinding_budget_and_cancel(lab):
    policy = ScopePolicy(rules=(make_rule("include", "domain", "t.test", ports=[lab.port]),))

    class R:
        async def resolve(self, host, port):
            return ["127.0.0.1"]

    async def go():
        async with ScopeProxy(policy, LIM, resolver=R()) as p, await _client(p) as c:
            r = await c.get(f"http://t.test:{lab.port}/api/v1/health")
            assert r.status_code == 403 and r.headers["x-apisec-blocked"] == "blocked_address"
        tok = CancelToken()
        lab_policy = ScopePolicy(
            rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[lab.port]),), allow_private_cidrs=("127.0.0.1/32",)
        )
        async with ScopeProxy(lab_policy, LIM, budget=Budget(1), cancel=tok) as p, await _client(p) as c:
            assert (await c.get(lab.url + "/api/v1/health")).status_code == 200
            assert (await c.get(lab.url + "/api/v1/health")).status_code == 429
            tok.cancel()
            assert (await c.get(lab.url + "/api/v1/health")).status_code == 503

    asyncio.run(go())
    assert lab.state["requests"] == 1


def test_proxy_checks_every_request_on_a_reused_connection(lab):
    """A second request smuggled on the same connection must not bypass a path exclusion."""
    policy = ScopePolicy(
        rules=(
            make_rule("include", "cidr", "127.0.0.1/32", ports=[lab.port]),
            make_rule("exclude", "url_prefix", f"{lab.url}/api/v1/admin"),
        ),
        allow_private_cidrs=("127.0.0.1/32",),
    )

    async def go():
        async with ScopeProxy(policy, LIM) as p:
            r, w = await asyncio.open_connection("127.0.0.1", p.port)
            ok = f"GET {lab.url}/api/v1/health HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n"
            bad = f"GET {lab.url}/api/v1/admin/users HTTP/1.1\r\nHost: x\r\n\r\n"
            w.write((ok + bad).encode())
            await w.drain()
            data = await asyncio.wait_for(r.read(), 5)
            w.close()
            assert b'"status":"ok"' in data
            async with await _client(p) as c:
                assert (await c.get(lab.url + "/api/v1/admin/users")).headers["x-apisec-blocked"] == "excluded"
            # CONNECT cannot see paths: with a path exclusion present the tunnel is refused
            r, w = await asyncio.open_connection("127.0.0.1", p.port)
            w.write(f"CONNECT 127.0.0.1:{lab.port} HTTP/1.1\r\n\r\n".encode())
            line = await r.readline()
            head = await r.read(300)
            w.close()
            assert b"403" in line and b"path_exclusion_unenforceable" in head

    asyncio.run(go())
    assert not any("/admin" in x for x in lab.state["paths"])
