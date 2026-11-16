"""Go <-> Python message contract: real worker output must satisfy the published JSON Schemas."""

import asyncio
import json
import subprocess
from pathlib import Path

import jsonschema
import pytest

from apisec.domain.urls import UrlError, normalize_url
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits
from apisec.recon.base import AdapterContext
from apisec.recon.native.goworker import GoCrawlerAdapter, build_request, goworker_path

CONTRACTS = Path(__file__).parents[2] / "workers" / "contracts"
REQ = json.loads((CONTRACTS / "worker-request.schema.json").read_text())
EVT = json.loads((CONTRACTS / "worker-event.schema.json").read_text())
pytestmark = pytest.mark.skipif(goworker_path() is None, reason="Go worker not built")


def ctx(policy, tmp_path, targets):
    lim = Limits(global_rps=300, per_host_rps=300)
    return AdapterContext("scan-1", policy, lim, Budget(100), CancelToken(), tmp_path, targets=targets)


def run_worker(request):
    p = subprocess.run([goworker_path(), "run"], input=json.dumps(request).encode(), capture_output=True, timeout=30)
    return p.returncode, [json.loads(line) for line in p.stdout.splitlines()]


def test_request_and_events_match_schemas(lab, lab_policy, tmp_path):
    for kind in ("crawl", "probe"):
        req = build_request(
            kind, ctx(lab_policy, tmp_path, [lab.url + "/", "http://169.254.169.254/"]), [lab.url + "/", "http://169.254.169.254/"], 30
        )
        jsonschema.validate(req, REQ)
        code, events = run_worker(req)
        assert code == 0 and events[-1]["type"] == "summary"
        for e in events:
            jsonschema.validate(e, EVT)
        assert any(e["type"] == "blocked" and "169.254" in e["url"] for e in events)
        assert events[-1]["requests_sent"] <= 30


def test_worker_rejects_other_contract_major_and_unknown_fields(lab_policy, tmp_path):
    req = build_request("probe", ctx(lab_policy, tmp_path, []), [], 1)
    assert run_worker({**req, "contract_version": "2.0"})[0] == 2
    assert run_worker({**req, "surprise": True})[0] == 2


def test_url_normalisation_parity_with_python():
    vectors = json.loads((CONTRACTS / "url-vectors.json").read_text())["vectors"]
    for v in vectors:  # the committed vectors must still describe the Python implementation
        try:
            canonical = normalize_url(v["input"]).canonical_with_query
        except UrlError:
            canonical = None
        assert (canonical is not None) == v["ok"] and canonical == v.get("canonical"), v
    req = {
        "contract_version": "1.0",
        "job_id": "n",
        "kind": "normalize",
        "targets": [v["input"] for v in vectors],
        "scope": {"rules": [], "allow_private_cidrs": [], "default_ports": []},
        "limits": {},
    }
    _, events = run_worker(req)
    got = {e["input"]: e for e in events if e["type"] == "normalize_result"}
    for v in vectors:
        assert got[v["input"]]["ok"] == v["ok"] and got[v["input"]].get("canonical") == v.get("canonical"), v


def test_adapter_refunds_unused_budget(lab, lab_policy, tmp_path):
    c = ctx(lab_policy, tmp_path, [lab.url + "/"])

    async def go():
        return [e async for e in GoCrawlerAdapter().run(c)]

    events = asyncio.run(go())
    assert any(e.url.endswith("/api/v1/health") for e in events)
    assert 0 < c.budget.used == lab.state["requests"] < 100
