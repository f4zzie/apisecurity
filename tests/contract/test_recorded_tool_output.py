"""Parsers and invocations checked against output recorded from the real, pinned tools.

Each fixture line below was captured from the real binary during the release-candidate audit
(`docs/integrations/verification-matrix.md`). These tests stop a parser drifting back to an imagined format.
"""

from pathlib import Path

import pytest

from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits
from apisec.integrations.registry import get_registry
from apisec.recon.base import AdapterContext, JsDocument


def ctx(tmp_path, **kw):
    policy = ScopePolicy(rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[45423]),), allow_private_cidrs=("127.0.0.1/32",))
    base = {"scan_id": "t", "policy": policy, "limits": Limits(), "budget": Budget(10), "cancel": CancelToken(),
            "workdir": tmp_path, "targets": ["http://127.0.0.1:45423/"], "domains": [], "urls": [],
            "js_documents": [], "options": {}}  # fmt: skip
    return AdapterContext(**{**base, **kw})


def test_kiterunner_real_output_and_no_spoofed_headers(tmp_path):
    a = get_registry().create("kiterunner")
    c = ctx(tmp_path, wordlist_dir=Path("configs/wordlists"))
    argv, _ = next(iter(a.invocations(c, "kr")))
    joined = " ".join(argv).lower()
    assert "x-forwarded-for" not in joined and "chrome" not in joined
    assert argv[argv.index("-H") + 1].startswith("User-Agent: APIsec") and argv[argv.index("--user-agent") + 1].startswith("APIsec")
    recorded = [
        '{"method":"GET","target":"http://127.0.0.1:45423/","path":"/api/v1/health","responses":[{"uri":"","sc":200,"len":15}],"time":"2026-11-16T12:44:12+03:00"}',
        '{"method":"GET","target":"http://127.0.0.1:45423/","path":"/openapi.json","responses":[{"uri":"","sc":200,"len":8762}],"time":"2026-11-16T12:44:12+03:00"}',
        '{"level":"info","results":4,"duration":127.6,"message":"scan complete"}',
        "not json",
    ]
    events = [e for line in recorded for e in a._safe_parse(line, c)]  # the runner's path: bad lines are skipped and noted
    assert c.notes == ["kiterunner: unparseable output line skipped"]
    assert [(e.url, e.status_code, str(e.classification)) for e in events] == [
        ("http://127.0.0.1:45423/api/v1/health", 200, "guessed"),
        ("http://127.0.0.1:45423/openapi.json", 200, "guessed"),
    ]


def test_xnlinkfinder_gets_a_directory_on_stdin_and_ignores_non_links(tmp_path):
    a = get_registry().create("xnlinkfinder")
    js = tmp_path / "app.js"
    js.write_text('fetch("/api/v1/login")')
    c = ctx(tmp_path, js_documents=[JsDocument("http://127.0.0.1:45423/static/app.js", js, "0" * 64)])
    argv, stdin = next(iter(a.invocations(c, "xnLinkFinder")))
    folder = Path(stdin.decode().strip())
    assert "-i" not in argv and folder.is_dir() and (folder / "script.js").read_text() == js.read_text()
    assert argv[argv.index("-op") + 1] == str(folder / "parameters.txt") and argv[argv.index("-sf") + 1] == "127.0.0.1"
    recorded = ["/users/", "/api/v1/internal/metrics", "/api/v1/login", "/graphql", "limit", "Processing files in directory /x:"]
    urls = [e.url for line in recorded for e in a.parse_line(line, c)]
    assert urls == ["http://127.0.0.1:45423/users/", "http://127.0.0.1:45423/api/v1/internal/metrics",
                    "http://127.0.0.1:45423/api/v1/login", "http://127.0.0.1:45423/graphql"]  # fmt: skip


def test_waybackurls_dated_lines_are_historical(tmp_path):
    a = get_registry().create("waybackurls")
    c = ctx(tmp_path, domains=["example.net"], options={"hosts": ["example.net"]})
    argv, stdin = next(iter(a.invocations(c, "waybackurls")))
    assert argv == ["waybackurls", "-dates", "-no-subs"] and stdin == b"example.net\n"
    events = [e for line in ["2015-05-17T02:12:02Z http://example.net/%22", "garbage"] for e in a.parse_line(line, c)]
    assert len(events) == 1 and str(events[0].classification) == "historical" and events[0].source_timestamp.year == 2015


@pytest.mark.parametrize("phase", ["services", "methods"])
def test_grpcurl_reflection_listing(tmp_path, phase):
    a = get_registry().create("grpcurl")
    c = ctx(tmp_path, options={"pinned": {"127.0.0.1": "127.0.0.1"}})
    gen = iter(a.invocations(c, "grpcurl"))
    argv, _ = next(gen)
    assert argv[-1] == "list" and "127.0.0.1:45423" in argv
    for line in ["grpc.health.v1.Health", "grpc.reflection.v1alpha.ServerReflection"]:
        assert list(a.parse_line(line, c)) == []
    assert c.options["_services"] == ["grpc.health.v1.Health"]  # reflection itself is not inventory
    if phase == "methods":
        argv, _ = next(gen)
        assert argv[-2:] == ["list", "grpc.health.v1.Health"]
        events = [e for line in ["grpc.health.v1.Health.Check", "grpc.health.v1.Health.Watch"] for e in a.parse_line(line, c)]
        assert [(e.raw["grpc_method"], e.api_type) for e in events] == [("Check", "grpc"), ("Watch", "grpc")]
