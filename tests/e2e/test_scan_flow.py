import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from apisec.application import services as svc
from apisec.domain.errors import AuthorizationNotAcknowledged, Conflict, ValidationFailed
from apisec.engine.worker import process_one, run_scan_now
from apisec.infrastructure.db import models as m
from tests.e2e_helpers import lab_project

FX = Path(__file__).parents[1] / "fixtures" / "imports"
FAST = {"global_rps": 300, "per_host_rps": 300}


def plan(db, pid, profile, **kw):
    with db.session_scope() as s:
        return svc.plan_scan(s, svc.get_project(s, pid), profile, budgets={**FAST, **kw.pop("budgets", {})}, **kw).id


def status(db, scan_id):
    with db.session_scope() as s:
        return svc.scan_status(s, svc.get_scan(s, scan_id))


def test_scan_requires_authorization_scope_and_in_scope_targets(db, lab):
    with db.session_scope() as s:
        p = svc.create_project(s, "P", "p")
        with pytest.raises(AuthorizationNotAcknowledged):
            svc.plan_scan(s, p)
        with pytest.raises(ValidationFailed):
            svc.acknowledge_authorization(s, p, "me", "ok")
        svc.acknowledge_authorization(s, p, "me", "Written permission from the system owner, ref 42.")
        with pytest.raises(ValidationFailed, match="include rules"):
            svc.plan_scan(s, p)
        svc.add_scope_rule(s, p, "include", "domain", "api.example.com")
        svc.add_target(s, p, "other", "https://other.example.net/")
        preview = svc.scope_preview(s, p, ["http://169.254.169.254/"])
        assert not preview["ready"] and [t["reason"] for t in preview["targets"]] == ["not_in_scope", "not_in_scope"]
        with pytest.raises(ValidationFailed, match="outside the scope"):
            svc.plan_scan(s, p)
        with pytest.raises(ValidationFailed):
            svc.plan_scan(s, p, "nonsense")


def test_passive_scan_sends_nothing_to_target_and_survives_missing_tools(db, lab, monkeypatch):
    from apisec.recon.native import passive

    async def no_network(self, ctx):
        return
        yield

    monkeypatch.setattr(passive.CertificateTransparencyAdapter, "run", no_network)
    pid = lab_project(db, lab)
    with db.session_scope() as s:
        imp = svc.store_import(s, svc.get_project(s, pid), "openapi", (FX / "petstore-3.1.yaml").read_bytes(), "spec.yaml", lab.url)
    scan_id = plan(db, pid, "passive", imports=[imp])
    assert run_scan_now(scan_id) == "completed"
    st = status(db, scan_id)
    assert lab.state["requests"] == 0 and st["stats"]["requests_used"] == 0
    by = {a["adapter"]: a["status"] for a in st["adapters"]}
    assert by["gau"] == by["subfinder"] == by["waybackurls"] == "unavailable" and by["openapi"] == "completed"
    assert st["coverage"]["endpoints_total"] == 5 and st["coverage"]["endpoints_validated"] == 0
    assert "gau" in st["coverage"]["adapters_unavailable"] and len(st["config_hash"]) == 64
    assert any("remote $ref" in line for line in st["limitations"])
    assert any("never validated" in line for line in st["coverage"]["limitations"])
    assert st["tool_versions"]["dns"]["available"] and not st["tool_versions"]["gau"]["available"]


def test_standard_scan_discovers_from_independent_sources_and_validates(db, lab):
    pid = lab_project(db, lab)
    with db.session_scope() as s:
        p = svc.get_project(s, pid)
        imp = svc.store_import(s, p, "har", (FX / "traffic.har").read_bytes(), "t.har")
    scan_id = plan(db, pid, "standard", imports=[imp], adapters={"disabled": ["crtsh"]})
    assert run_scan_now(scan_id) == "completed"
    st = status(db, scan_id)
    by = {a["adapter"]: a for a in st["adapters"]}
    assert by["apisec-crawler"]["status"] == by["go-crawler"]["status"] == by["apisec-js"]["status"] == "completed"
    assert by["httpx"]["status"] == "unavailable" and "different program" in by["httpx"]["error"]
    with db.session_scope() as s:
        eps = {(e.method, e.path_template): e for e in s.scalars(select(m.Endpoint))}
        health = eps[("GET", "/api/v1/health")]
        assert {"apisec-crawler", "go-crawler"} <= set(health.sources) and health.classification == "validated"
        js_only = eps[("GET", "/api/v1/internal/metrics")]
        assert js_only.sources == ["apisec-js"] and js_only.source_classification == "javascript_reference"
        assert js_only.validation_state == "not_found" and js_only.classification == "javascript_reference"
        assert eps[("POST", "/api/v1/login")].validation_state == "unvalidated"
        assert not any("out-of-scope" in e.host or "example.com" in e.host for e in eps.values())
        assert not any(e.path_template.startswith("/api/v1/admin") for e in eps.values())
    cov = st["coverage"]
    assert cov["endpoints_validated"] >= 3 and cov["source_contribution"]["apisec-js"] >= 3
    assert cov["request_budget"]["used"] == st["stats"]["requests_used"] > 0
    assert not any(p.startswith(("POST", "PUT", "DELETE")) for p in lab.state["paths"])
    assert not any("/admin" in p for p in lab.state["paths"])  # exclusion honoured by every component


def test_comprehensive_scan_runs_real_external_tool_through_scope_proxy(db, lab):
    import shutil

    if not shutil.which("ffuf"):
        pytest.skip("ffuf not installed")
    pid = lab_project(db, lab)
    scan_id = plan(
        db,
        pid,
        "custom",
        stages=["active_discovery", "validation"],
        adapters={"enabled": ["ffuf"], "options": {"ffuf": {"wordlist": "../../etc/passwd"}}},
    )
    assert run_scan_now(scan_id) == "completed"
    assert {a["adapter"]: a["status"] for a in status(db, scan_id)["adapters"]}["ffuf"] == "failed"  # traversal refused
    assert lab.state["requests"] == 0
    lab.reset()
    scan_id = plan(db, pid, "custom", stages=["active_discovery", "validation"], adapters={"enabled": ["ffuf"]})
    assert run_scan_now(scan_id) == "completed"
    st = status(db, scan_id)
    ffuf = next(a for a in st["adapters"] if a["adapter"] == "ffuf")
    assert ffuf["status"] == "completed" and ffuf["events"] >= 2, ffuf
    with db.session_scope() as s:
        found = {e.path_template: e for e in s.scalars(select(m.Endpoint)) if "ffuf" in e.sources}
        assert "/api/v1/health" in found and found["/api/v1/health"].source_classification == "guessed"
        assert found["/api/v1/health"].validation_state == "live"
        assert not any(p.startswith("/api/v1/admin") for p in found)
    assert st["stats"]["by_purpose"].get("proxy", 0) > 0  # ffuf's traffic was counted against the budget
    # (ffuf's auto-calibration probes random names such as /adminXyz; those are in scope)
    assert not [p for p in lab.state["paths"] if "/api/v1/admin" in p]


def test_budget_is_enforced_across_the_scan(db, lab):
    pid = lab_project(db, lab)
    scan_id = plan(db, pid, "standard", budgets={"total_requests": 6}, adapters={"disabled": ["crtsh", "go-crawler", "go-probe"]})
    assert run_scan_now(scan_id) == "completed"
    st = status(db, scan_id)
    assert st["stats"]["requests_used"] <= 6 and lab.state["requests"] <= 6
    assert any("budget" in line for line in st["limitations"])


def test_cancellation_and_queue(db, lab):
    pid = lab_project(db, lab)
    scan_id = plan(db, pid, "standard", budgets={"global_rps": 2, "per_host_rps": 2}, adapters={"disabled": ["crtsh"]})
    with db.session_scope() as s:
        svc.enqueue_scan(s, svc.get_scan(s, scan_id))
        with pytest.raises(Conflict):
            svc.enqueue_scan(s, svc.get_scan(s, scan_id))
    t = threading.Thread(target=process_one, args=(1.0,))
    t.start()
    for _ in range(100):
        if status(db, scan_id)["status"] == "running" and lab.state["requests"] > 0:
            break
        time.sleep(0.05)
    with db.session_scope() as s:
        svc.cancel_scan(s, svc.get_scan(s, scan_id))
    t.join(timeout=20)
    assert not t.is_alive()
    st = status(db, scan_id)
    assert st["status"] == "cancelled" and "running" not in st["stages"].values()
    time.sleep(0.5)  # let a request that was already on the wire complete
    sent = lab.state["requests"]
    time.sleep(0.8)
    assert lab.state["requests"] == sent  # nothing keeps running after the kill switch
    queued = plan(db, pid, "passive")
    with db.session_scope() as s:
        svc.cancel_scan(s, svc.get_scan(s, queued))
    assert status(db, queued)["status"] == "cancelled"


def test_failed_scan_resumes_from_checkpoint(db, lab, monkeypatch):
    from apisec.engine import orchestrator

    pid = lab_project(db, lab)
    scan_id = plan(db, pid, "standard", adapters={"disabled": ["crtsh", "go-crawler", "go-probe"]})
    real = orchestrator.EndpointValidator.validate_all

    async def boom(self, revalidate=False):
        raise RuntimeError("worker crashed")

    monkeypatch.setattr(orchestrator.EndpointValidator, "validate_all", boom)
    assert run_scan_now(scan_id) == "failed"
    st = status(db, scan_id)
    assert st["stages"]["active_discovery"] == "completed" and "worker crashed" in st["error"]
    crawled = lab.state["requests"]
    monkeypatch.setattr(orchestrator.EndpointValidator, "validate_all", real)
    assert run_scan_now(scan_id) == "completed"
    st = status(db, scan_id)
    assert st["stages"]["validation"] == "completed"
    assert [a["adapter"] for a in st["adapters"]].count("apisec-crawler") == 1  # discovery was not repeated
    assert lab.state["requests"] > crawled
