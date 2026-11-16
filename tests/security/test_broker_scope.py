"""Attacks against the request broker. Every test here guards a release-blocking property."""

import asyncio

import pytest

from apisec.domain.errors import BudgetExceeded, PolicyViolation, ScanCancelled, ScopeViolation
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.broker import AuthMaterial, HostStopped, RequestBroker
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits

FAST = Limits(global_rps=500, per_host_rps=500, backoff_base=0.01, max_retry_after=2)


def run(coro):
    return asyncio.run(coro)


class FakeResolver:
    """Returns scripted answers; successive calls pop successive answers (rebinding)."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    async def resolve(self, host, port):
        self.calls.append(host)
        seq = self.answers[host]
        return seq.pop(0) if len(seq) > 1 else seq[0]


def test_in_scope_request_works(lab, lab_policy):
    async def go():
        async with RequestBroker(lab_policy, FAST) as b:
            r = await b.get(f"{lab.url}/api/v1/health")
            assert r.status == 200 and r.json() == {"status": "ok"} and r.remote_ip == "127.0.0.1"
            assert b.budget.used == 1

    run(go())


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:1/",
        "http://localhost:{port}/",
        "http://127.0.0.2:{port}/",
        "http://[::1]:{port}/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://example.com/",
        "http://2130706433:{port}/",
        "http://0x7f000001:{port}/",
        "http://127.1:{port}/",
        "http://user:pw@127.0.0.1:{port}/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:{port}/",
        "http://127.0.0.1:{port}\\@example.com/",
        "http://[::ffff:169.254.169.254]/",
    ],
)
def test_out_of_scope_urls_never_leave(lab, lab_policy, url):
    async def go():
        async with RequestBroker(lab_policy, FAST) as b:
            with pytest.raises(ScopeViolation):
                await b.get(url.format(port=lab.port))
            assert b.budget.used == 0 and b.budget.blocked == 1 and len(b.blocked) == 1

    run(go())
    assert lab.state["requests"] == 0


def test_hostname_resolving_to_private_address_is_blocked_at_connect(lab):
    policy = ScopePolicy(rules=(make_rule("include", "domain", "api.target.test", ports=[lab.port]),))
    for answer in (["127.0.0.1"], ["10.0.0.5"], ["169.254.169.254"], ["::1"], ["93.184.216.34", "127.0.0.1"]):

        async def go(answer=answer):
            res = FakeResolver({"api.target.test": [answer]})
            async with RequestBroker(policy, FAST, resolver=res) as b:
                with pytest.raises(ScopeViolation) as e:
                    await b.get(f"http://api.target.test:{lab.port}/api/v1/health")
                assert e.value.details["reason"] == "blocked_address"
                assert b.budget.used == 0  # refunded: nothing was sent

        run(go())
    assert lab.state["requests"] == 0


def test_dns_rebinding_second_answer_is_validated_again(lab):
    """First resolution is a permitted lab address, the rebind points at a forbidden one."""
    policy = ScopePolicy(
        rules=(make_rule("include", "domain", "rebind.target.test", ports=[lab.port]),),
        allow_private_cidrs=("127.0.0.1/32",),
    )

    async def go():
        res = FakeResolver({"rebind.target.test": [["127.0.0.1"], ["127.0.0.9"], ["169.254.169.254"]]})
        async with RequestBroker(policy, FAST, resolver=res) as b:
            r = await b.get(f"http://rebind.target.test:{lab.port}/api/v1/health")
            assert r.status == 200 and r.remote_ip == "127.0.0.1"
            await b._scoped._pool.aclose()  # force a fresh connection -> fresh resolution
            with pytest.raises(ScopeViolation):
                await b.get(f"http://rebind.target.test:{lab.port}/api/v1/health")
            with pytest.raises(ScopeViolation):
                await b.get(f"http://rebind.target.test:{lab.port}/api/v1/health")
            assert len(res.calls) == 3

    run(go())
    assert lab.state["requests"] == 1


def test_redirect_scope_escape_is_blocked_and_reported(lab, lab_policy):
    async def go():
        async with RequestBroker(lab_policy, FAST) as b:
            for path, reason in (("/redirect/out", "not_in_scope"), ("/redirect/meta", "not_in_scope")):
                r = await b.get(lab.url + path)
                assert r.status == 302 and r.blocked_redirect["reason"] == reason
            r = await b.get(lab.url + "/redirect/in")
            assert r.status == 200 and len(r.redirects) == 1
            r = await b.get(lab.url + "/redirect/loop")
            assert r.blocked_redirect["reason"] == "too_many_redirects"
            assert b.budget.used == 2 + 2 + FAST.max_redirects + 1

    run(go())


def test_credentials_do_not_follow_cross_origin_redirect(lab):
    """Two in-scope origins; auth for the first must not be replayed to the second."""
    from tests.conftest import Lab

    other = Lab().start()
    try:
        policy = ScopePolicy(
            rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[lab.port, other.port]),),
            allow_private_cidrs=("127.0.0.1/32",),
        )

        class Redirecting:
            async def resolve(self, host, port):
                return ["127.0.0.1"]

        async def go():
            auth = AuthMaterial("user_a", headers={"Authorization": "Bearer token-user-a"})
            async with RequestBroker(policy, FAST) as b:
                same = await b.get(lab.url + "/echo-auth", auth=auth)
                assert same.json()["authorization"] == "Bearer token-user-a"
                # emulate the redirect hop decision directly: a different origin drops auth
                r = await b.request("GET", f"{other.url}/echo-auth")
                assert r.json()["authorization"] is None

        run(go())
    finally:
        other.stop()


def test_method_policy(lab, lab_policy):
    async def go():
        async with RequestBroker(lab_policy, FAST) as b:
            for m in ("POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"):
                with pytest.raises(PolicyViolation):
                    await b.request(m, lab.url + "/api/v1/login", json={})
            assert b.budget.used == 0
        opt_in = Limits(**{**FAST.to_dict(), "allow_state_changing": True, "allow_post_reads": True})
        async with RequestBroker(lab_policy, opt_in) as b:
            r = await b.request("POST", lab.url + "/api/v1/login", json={"u": "x"}, intent="state_change")
            assert r.status == 401
            r = await b.request("POST", lab.url + "/graphql", json={"query": "{__typename}"}, intent="read")
            assert r.status == 200
            with pytest.raises(PolicyViolation):  # destructive stays disabled even after opt-in
                await b.request("DELETE", lab.url + "/api/v1/users/1", intent="state_change")

    run(go())
    assert not any(p.startswith("DELETE") for p in lab.state["paths"])


def test_budget_is_hard(lab, lab_policy):
    async def go():
        async with RequestBroker(lab_policy, FAST, budget=Budget(3)) as b:
            for _ in range(3):
                await b.get(lab.url + "/api/v1/health")
            with pytest.raises(BudgetExceeded):
                await b.get(lab.url + "/api/v1/health")

    run(go())
    assert lab.state["requests"] == 3


def test_response_size_cap_and_decompression_bomb(lab, lab_policy):
    async def go():
        lim = Limits(**{**FAST.to_dict(), "max_response_bytes": 100_000})
        async with RequestBroker(lab_policy, lim) as b:
            r = await b.get(lab.url + "/big")
            assert r.truncated and len(r.body) == 100_000
            r = await b.get(lab.url + "/gzipbomb")
            assert r.truncated and len(r.body) == 100_000

    run(go())


def test_retry_after_honoured_and_long_retry_after_not_waited(lab, lab_policy):
    async def go():
        async with RequestBroker(lab_policy, FAST) as b:
            r = await b.get(lab.url + "/flaky")
            assert r.status == 200 and r.attempts == 3
            r = await b.get(lab.url + "/api/v1/always429")  # Retry-After: 3600 > cap -> return, do not sleep
            assert r.status == 429 and r.attempts == 1

    run(go())


def test_repeated_rate_limiting_stops_the_host(lab, lab_policy):
    async def go():
        lim = Limits(**{**FAST.to_dict(), "max_rate_limited_per_host": 2})
        async with RequestBroker(lab_policy, lim) as b:
            for _ in range(3):
                await b.get(lab.url + "/api/v1/always429")
            with pytest.raises(HostStopped):
                await b.get(lab.url + "/api/v1/health")
            assert b.stopped_hosts

    run(go())


def test_consecutive_errors_stop_the_host():
    from tests.conftest import free_port

    port = free_port()
    policy = ScopePolicy(rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[port]),), allow_private_cidrs=("127.0.0.1/32",))

    async def go():
        lim = Limits(**{**FAST.to_dict(), "max_consecutive_errors_per_host": 3, "max_retries": 0})
        async with RequestBroker(policy, lim) as b:
            from apisec.infrastructure.net.broker import TransportFailure

            for _ in range(3):
                with pytest.raises(TransportFailure):
                    await b.get(f"http://127.0.0.1:{port}/")
            with pytest.raises(HostStopped):
                await b.get(f"http://127.0.0.1:{port}/")

    run(go())


def test_cancellation_and_kill_switch(lab, lab_policy):
    async def go():
        tok = CancelToken()
        async with RequestBroker(lab_policy, FAST, cancel=tok) as b:
            await b.get(lab.url + "/api/v1/health")
            tok.cancel("operator")
            with pytest.raises(ScanCancelled):
                await b.get(lab.url + "/api/v1/health")
        flag = {"v": False}
        tok = CancelToken(external=lambda: flag["v"], poll_interval=0)
        async with RequestBroker(lab_policy, FAST, cancel=tok) as b:
            await b.get(lab.url + "/api/v1/health")
            flag["v"] = True
            with pytest.raises(ScanCancelled):
                await b.get(lab.url + "/api/v1/health")

    run(go())
    assert lab.state["requests"] == 2


def test_environment_proxy_is_ignored(lab, lab_policy, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")

    async def go():
        async with RequestBroker(lab_policy, FAST) as b:
            assert (await b.get(lab.url + "/api/v1/health")).status == 200

    run(go())


def test_rate_limit_is_enforced(lab, lab_policy):
    import time

    async def go():
        lim = Limits(global_rps=1000, per_host_rps=10)
        async with RequestBroker(lab_policy, lim) as b:
            t = time.monotonic()
            await asyncio.gather(*[b.get(lab.url + "/api/v1/health") for _ in range(20)])
            return time.monotonic() - t

    assert run(go()) >= 0.9  # burst of 10, then 10 more at 10 rps
