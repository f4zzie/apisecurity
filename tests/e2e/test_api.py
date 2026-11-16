"""REST API: authentication, project-level RBAC, the full reconnaissance flow, and reports."""

import io
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FX = Path(__file__).parents[1] / "fixtures" / "imports"
ADMIN = {"email": "admin@lab.test", "password": "correct-horse-battery-1"}
STATEMENT = "Security testing: NOT IMPLEMENTED / NOT RUN."


@pytest.fixture
def api(db, monkeypatch):
    from apisec.application import access
    from apisec.config import settings as settings_mod
    from apisec_api.main import create_app

    monkeypatch.setenv("APISEC_BOOTSTRAP_ADMIN_EMAIL", ADMIN["email"])
    monkeypatch.setenv("APISEC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN["password"])
    monkeypatch.setenv("APISEC_LOG_LEVEL", "WARNING")
    settings_mod.reset_settings_cache()
    access.reset_throttle()
    with TestClient(create_app()) as client:
        yield client


def login(api, email=ADMIN["email"], password=ADMIN["password"]):
    r = api.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def make_user(api, admin, email, password="another-long-password-1"):
    assert api.post("/api/v1/users", json={"email": email, "password": password}, headers=admin).status_code == 201
    return login(api, email, password)


def lab_project(api, h, lab, slug="lab"):
    p = api.post("/api/v1/projects", json={"name": "Lab", "slug": slug}, headers=h).json()
    pid = p["id"]
    base = f"/api/v1/projects/{pid}"
    assert api.post(f"{base}/authorization", json={"statement": "Loopback minilab owned by the test suite."}, headers=h).status_code == 200
    assert (
        api.post(f"{base}/scope/rules", json={"kind": "cidr", "pattern": "127.0.0.1/32", "ports": [lab.port]}, headers=h).status_code == 201
    )
    assert (
        api.post(
            f"{base}/scope/rules", json={"action": "exclude", "kind": "url_prefix", "pattern": f"{lab.url}/api/v1/admin"}, headers=h
        ).status_code
        == 201
    )
    assert api.post(f"{base}/scope/private-ranges", json={"cidr": "127.0.0.1/32"}, headers=h).status_code == 200
    assert api.post(f"{base}/targets", json={"base_url": lab.url}, headers=h).status_code == 201
    return base


def wait_scan(api, h, base, scan_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        st = api.get(f"{base}/scans/{scan_id}", headers=h).json()
        if st["status"] in ("completed", "failed", "cancelled"):
            return st
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {st}")


def test_authentication(api):
    assert api.get("/api/v1/health").json()["status"] == "ok"
    for path in ("/api/v1/projects", "/api/v1/meta", "/api/v1/tools", "/api/v1/users", "/api/v1/auth/me"):
        r = api.get(path)
        assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated" and r.headers["www-authenticate"] == "Bearer"
    assert api.get("/api/v1/projects", headers={"Authorization": "Bearer apisec_forged"}).status_code == 401
    assert api.get("/api/v1/projects", headers={"Authorization": "Basic YTpi"}).status_code == 401
    bad = api.post("/api/v1/auth/login", json={"email": ADMIN["email"], "password": "wrong"})
    unknown = api.post("/api/v1/auth/login", json={"email": "nobody@lab.test", "password": "wrong"})
    assert bad.status_code == unknown.status_code == 401 and bad.json() == unknown.json()  # no account enumeration
    h = login(api)
    me = api.get("/api/v1/auth/me", headers=h).json()
    assert me["email"] == ADMIN["email"] and me["is_superuser"]
    ci = api.post("/api/v1/auth/tokens", json={"name": "ci", "days": 30}, headers=h).json()["token"]
    assert api.get("/api/v1/projects", headers={"Authorization": f"Bearer {ci}"}).status_code == 200
    assert api.post("/api/v1/auth/logout", headers=h).status_code == 204
    assert api.get("/api/v1/projects", headers=h).status_code == 401  # session revoked
    meta = api.get("/api/v1/meta", headers={"Authorization": f"Bearer {ci}"}).json()
    assert meta["security_testing"]["implemented"] is False and meta["security_testing"]["statement"] == STATEMENT
    assert meta["mode"] == "reconnaissance" and meta["excluded_tools"] == ["amass", "nuclei"]


def test_login_throttling(api):
    for _ in range(5):
        assert api.post("/api/v1/auth/login", json={"email": ADMIN["email"], "password": "x"}).status_code == 401
    r = api.post("/api/v1/auth/login", json=ADMIN)  # correct password, but the account is throttled
    assert r.status_code == 401 and "too many" in r.json()["error"]["message"]


def test_project_level_rbac_and_cross_project_isolation(api, lab):
    admin = login(api)
    alice = make_user(api, admin, "alice@lab.test")
    bob = make_user(api, admin, "bob@lab.test")
    carol = make_user(api, admin, "carol@lab.test")
    assert api.get("/api/v1/users", headers=alice).status_code == 403
    assert (
        api.post(
            "/api/v1/users", json={"email": "x@lab.test", "password": "long-enough-pass-1", "superuser": True}, headers=alice
        ).status_code
        == 403
    )
    base_a = lab_project(api, alice, lab, "alice-proj")
    base_b = lab_project(api, bob, lab, "bob-proj")
    # no role -> the project does not exist as far as the caller can tell
    for method, path in (
        ("get", base_a),
        ("get", f"{base_a}/endpoints"),
        ("get", f"{base_a}/scans"),
        ("get", f"{base_a}/scope"),
        ("delete", base_a),
        ("get", f"{base_a}/audit"),
    ):
        r = getattr(api, method)(path, headers=bob)
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found", (method, path)
    assert api.post(f"{base_a}/scans", json={"profile": "passive"}, headers=bob).status_code == 404
    assert [p["slug"] for p in api.get("/api/v1/projects", headers=bob).json()] == ["bob-proj"]
    assert {p["slug"] for p in api.get("/api/v1/projects", headers=admin).json()} == {"alice-proj", "bob-proj"}

    # viewer: read only
    assert api.put(f"{base_a}/members", json={"email": "carol@lab.test", "role": "viewer"}, headers=alice).status_code == 200
    assert api.get(f"{base_a}/endpoints", headers=carol).status_code == 200
    for path, body in (
        (f"{base_a}/targets", {"base_url": lab.url + "/x"}),
        (f"{base_a}/scans", {"profile": "passive"}),
        (f"{base_a}/scope/rules", {"kind": "domain", "pattern": "evil.example"}),
        (f"{base_a}/members", {"email": "bob@lab.test", "role": "viewer"}),
        (f"{base_a}/authorization", {"statement": "I say so, at length, because I can."}),
    ):
        r = api.post(path, json=body, headers=carol) if "members" not in path else api.put(path, json=body, headers=carol)
        assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied", path
    assert api.get(f"{base_a}/auth-contexts", headers=carol).status_code == 403
    assert api.get(f"{base_a}/audit", headers=carol).status_code == 403

    # analyst: may scan, may not change scope; admin: scope but not private ranges or deletion
    api.put(f"{base_a}/members", json={"email": "carol@lab.test", "role": "analyst"}, headers=alice)
    scan = api.post(f"{base_a}/scans", json={"profile": "passive"}, headers=carol)
    assert scan.status_code == 201
    assert api.post(f"{base_a}/scope/rules", json={"kind": "domain", "pattern": "evil.example"}, headers=carol).status_code == 403
    api.put(f"{base_a}/members", json={"email": "carol@lab.test", "role": "admin"}, headers=alice)
    assert api.post(f"{base_a}/scope/rules", json={"kind": "domain", "pattern": "api.example.com"}, headers=carol).status_code == 201
    assert api.post(f"{base_a}/scope/private-ranges", json={"cidr": "10.0.0.0/8"}, headers=carol).status_code == 403
    assert api.delete(base_a, headers=carol).status_code == 403
    assert (
        api.put(f"{base_a}/members", json={"email": "carol@lab.test", "role": "owner"}, headers=carol).status_code == 403
    )  # no self-promotion
    assert (
        api.put(f"{base_a}/members", json={"email": "alice@lab.test", "role": "viewer"}, headers=carol).status_code == 403
    )  # cannot demote an owner
    assert (
        api.put(f"{base_a}/members", json={"email": "alice@lab.test", "role": "admin"}, headers=alice).status_code == 409
    )  # last owner stays

    # object ids from one project are useless through another project's path
    scan_id = scan.json()["id"]
    rep = api.post(f"{base_a}/scans/{scan_id}/reports", json={"format": "json"}, headers=alice).json()
    assert api.get(f"{base_a}/reports/{rep['id']}/download", headers=alice).status_code == 200
    for path in (f"{base_b}/scans/{scan_id}", f"{base_b}/scans/{scan_id}/coverage", f"{base_b}/reports/{rep['id']}/download"):
        assert api.get(path, headers=bob).status_code == 404, path
    assert api.post(f"{base_b}/scans/{scan_id}/cancel", headers=bob).status_code == 404
    assert api.post(f"{base_b}/scans/{scan_id}/reports", json={"format": "json"}, headers=bob).status_code == 404
    target_a = api.get(f"{base_a}/targets", headers=alice).json()[0]["id"]
    assert api.delete(f"{base_b}/targets/{target_a}", headers=bob).status_code == 404
    rule_a = api.get(f"{base_a}/scope", headers=alice).json()["rules"][0]["id"]
    assert api.delete(f"{base_b}/scope/rules/{rule_a}", headers=bob).status_code == 404
    assert len(api.get(f"{base_a}/targets", headers=alice).json()) == 1


def test_validation_limits_and_error_shape(api, lab):
    h = login(api)
    base = lab_project(api, h, lab)
    for body, frag in (
        ({"profile": "standard", "budgets": {"total_requests": 10**9}}, "exceeds"),
        ({"profile": "standard", "budgets": {"allow_state_changing": True}}, "cannot be set"),
        ({"profile": "standard", "budgets": {"global_rps": -1}}, "non-negative"),
        ({"profile": "standard", "budgets": {"made_up": 1}}, "unknown"),
        ({"profile": "standard", "enable": ["nuclei"]}, None),
        ({"profile": "nonsense"}, None),
        ({"profile": "standard", "surprise": 1}, None),
    ):
        r = api.post(f"{base}/scans", json=body, headers=h)
        if body.get("enable"):
            assert (
                r.status_code == 201
                and "nuclei" not in r.json()["tool_versions"]
                and any("nuclei: not a registered adapter" in line for line in r.json()["limitations"])
            )
            continue
        assert r.status_code == 422 and r.json()["error"]["code"] == "validation_failed", body
        if frag:
            assert frag in r.json()["error"]["message"]
    assert api.post(f"{base}/scope/rules", json={"kind": "wildcard", "pattern": "*"}, headers=h).status_code == 422
    assert api.post(f"{base}/targets", json={"base_url": "file:///etc/passwd"}, headers=h).status_code == 422
    assert api.post(f"{base}/targets", json={"base_url": lab.url}, headers=h).status_code == 409
    assert api.get(f"{base}/scans/not-a-uuid", headers=h).status_code == 404
    assert api.get("/api/v1/nope", headers=h).json()["error"]["code"] == "not_found"
    assert api.get(f"{base}/endpoints?limit=100000", headers=h).status_code == 422
    r = api.post(
        f"{base}/imports", data={"kind": "openapi"}, files={"file": ("x.yaml", b"!!python/object/apply:os.system ['id']")}, headers=h
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsafe_document"
    # credentials are write-only
    r = api.post(f"{base}/auth-contexts", json={"name": "user_a", "secret_value": "token-user-a-SECRETVALUE"}, headers=h)
    assert r.status_code == 201 and "SECRETVALUE" not in r.text
    assert "SECRETVALUE" not in api.get(f"{base}/auth-contexts", headers=h).text
    assert "SECRETVALUE" not in api.get(f"{base}/audit", headers=h).text
    assert api.post(f"{base}/auth-contexts", json={"name": "user_b", "secret_ref": "literal-token"}, headers=h).status_code == 422


def test_full_reconnaissance_flow_through_the_api(api, lab):
    h = login(api)
    base = lab_project(api, h, lab)
    pv = api.post(f"{base}/scope/preview", json={"urls": ["http://169.254.169.254/", f"{lab.url}/api/v1/admin/users"]}, headers=h).json()
    assert pv["ready"] and [t["allowed"] for t in pv["targets"]] == [True, False, False]
    imp = api.post(
        f"{base}/imports", data={"kind": "openapi"}, files={"file": ("spec.yaml", (FX / "petstore-3.1.yaml").read_bytes())}, headers=h
    )
    assert imp.status_code == 201 and imp.json()["events"] == 15
    assert lab.state["requests"] == 0
    r = api.post(
        f"{base}/scans",
        headers=h,
        json={
            "profile": "standard",
            "disable": ["crtsh"],
            "import_ids": [imp.json()["artifact_id"]],
            "budgets": {"global_rps": 50, "per_host_rps": 20},
            "start": True,
        },
    )
    assert r.status_code == 201 and r.json()["status"] == "queued"
    scan_id = r.json()["id"]
    st = wait_scan(api, h, base, scan_id)
    assert st["status"] == "completed", st["error"]
    assert st["security_testing"]["status"] == "not_implemented" and st["limitations"][0].startswith(STATEMENT)
    assert st["stages"]["security_testing"] == "skipped" and st["stages"]["validation"] == "completed"
    assert api.post(f"{base}/scans/{scan_id}/cancel", headers=h).status_code == 409
    assert api.post(f"{base}/scans/{scan_id}/resume", headers=h).status_code == 409

    listing = api.get(f"{base}/scans", headers=h).json()
    assert listing["total"] == 1 and listing["items"][0]["endpoints_validated"] >= 3
    eps = api.get(f"{base}/endpoints?validation=live&limit=50", headers=h).json()
    assert eps["total"] >= 3 and all(e["validation_state"] == "live" for e in eps["items"])
    facets = api.get(f"{base}/endpoints/facets", headers=h).json()
    assert facets["source"]["openapi"] == 5 and "apisec-crawler" in facets["source"] and facets["validation"]["live"] >= 3
    paged = api.get(f"{base}/endpoints?limit=2&offset=1", headers=h).json()
    assert len(paged["items"]) == 2 and paged["total"] > 3 and paged["offset"] == 1
    health = next(e for e in api.get(f"{base}/endpoints?search=/api/v1/health", headers=h).json()["items"])
    detail = api.get(f"{base}/endpoints/{health['id']}", headers=h).json()
    sources = {o["source"] for o in detail["observations"]}
    assert {"apisec-crawler", "apisec-validator"} <= sources and detail["classification"] == "validated"
    crawl = next(o for o in detail["observations"] if o["source"] == "apisec-crawler")
    assert crawl["event"]["content_hash"] and crawl["scan_id"] == scan_id and crawl["classification"] == "observed"
    spec = api.get(f"{base}/endpoints?source=openapi", headers=h).json()["items"][0]
    assert api.get(f"{base}/endpoints/{spec['id']}", headers=h).json()["source_classification"] == "spec_defined"

    cov = api.get(f"{base}/scans/{scan_id}/coverage", headers=h).json()
    assert cov["coverage"]["endpoints_validated"] >= 3 and cov["security_testing"]["run"] is False
    assert cov["coverage"]["tests"]["applicable"] == 0 and cov["coverage"]["findings"] == {"confirmed": 0, "candidates": 0}
    assert api.get(f"{base}/findings", headers=h).json() == {"total": 0, "items": [], "security_testing": st["security_testing"]}
    assert api.get(f"{base}/assets", headers=h).json()[0]["host"] == "127.0.0.1"
    tools = api.get("/api/v1/tools?verify=true", headers=h).json()
    assert {"katana", "go-crawler"} <= {a["name"] for a in tools["adapters"]} and tools["excluded_by_policy"] == ["amass", "nuclei"]
    assert not {"zap", "schemathesis", "restler"} & {a["name"] for a in tools["adapters"]}
    actions = [a["action"] for a in api.get(f"{base}/audit?limit=200", headers=h).json()["items"]]
    assert {"scan.plan", "scan.enqueue", "scan.completed", "import.store", "scope.rule_add", "project.authorization_acknowledged"} <= set(
        actions
    )
    assert not any(p.startswith(("POST", "PUT", "DELETE")) or "/api/v1/admin" in p for p in lab.state["paths"])


def test_reports_all_formats(api, lab):
    import csv

    from pypdf import PdfReader

    h = login(api)
    base = lab_project(api, h, lab)
    api.post(f"{base}/auth-contexts", json={"name": "user_a", "secret_value": "token-user-a"}, headers=h)
    har = api.post(f"{base}/imports", data={"kind": "har"}, files={"file": ("t.har", (FX / "traffic.har").read_bytes())}, headers=h).json()
    scan_id = api.post(
        f"{base}/scans",
        headers=h,
        json={
            "profile": "standard",
            "disable": ["crtsh"],
            "start": True,
            "import_ids": [har["artifact_id"]],
            "budgets": {"global_rps": 50, "per_host_rps": 20},
        },
    ).json()["id"]
    assert wait_scan(api, h, base, scan_id)["status"] == "completed"
    out = {}
    for fmt in ("json", "csv", "html", "sarif", "pdf"):
        r = api.post(f"{base}/scans/{scan_id}/reports", json={"format": fmt}, headers=h)
        assert r.status_code == 201, r.text
        d = api.get(f"{base}/reports/{r.json()['id']}/download", headers=h)
        assert (
            d.status_code == 200 and d.headers["x-content-type-options"] == "nosniff" and "attachment" in d.headers["content-disposition"]
        )
        assert len(d.content) == r.json()["size"]
        out[fmt] = d.content
    assert api.post(f"{base}/scans/{scan_id}/reports", json={"format": "docx"}, headers=h).status_code == 422
    assert len(api.get(f"{base}/scans/{scan_id}/reports", headers=h).json()) == 5
    assert "artifact.download" in [a["action"] for a in api.get(f"{base}/audit?limit=200", headers=h).json()["items"]]

    doc = json.loads(out["json"])
    assert doc["security_testing"]["statement"] == STATEMENT and doc["security_testing"]["run"] is False
    assert doc["summary"]["confirmed_security_findings"] is None
    assert doc["summary"]["endpoints_discovered"] == doc["summary"]["endpoints_validated"] + doc["summary"]["endpoints_unvalidated"]
    assert doc["scan"]["id"] == scan_id and len(doc["reproducibility"]["config_hash"]) == 64 and doc["scope"]["targets"] == [lab.url + "/"]
    assert doc["limitations"][0].startswith(STATEMENT) and {a["adapter"] for a in doc["adapters"]} >= {"apisec-crawler", "har"}
    assert any(not e["validated"] for e in doc["endpoints"]) and any(e["validated"] for e in doc["endpoints"])
    assert doc["imports"][0]["used_by_this_scan"] and "findings" not in doc

    rows = list(csv.reader(io.StringIO(out["csv"].decode())))
    assert rows[0][0] == f"# {STATEMENT}" and rows[2][0] == "method"
    assert len(rows) - 3 == doc["summary"]["endpoints_discovered"]
    html = out["html"].decode()
    assert STATEMENT in html and "<script" not in html.lower() and "no security tests were run" in html
    assert "Content-Security-Policy" in html and "/api/v1/health" in html
    sarif = json.loads(out["sarif"])
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["results"] == [] and run["tool"]["driver"]["rules"] == []
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert notes[0]["descriptor"]["id"] == "APISEC-SECURITY-TESTING-NOT-RUN" and STATEMENT in notes[0]["message"]["text"]
    assert len(run["properties"]["endpointInventory"]) == doc["summary"]["endpoints_discovered"]
    assert out["pdf"][:5] == b"%PDF-"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(out["pdf"])).pages)
    assert STATEMENT in text and "Endpoint inventory" in text and "/api/v1/health" in text

    # nothing secret leaves the system in any format (identity token, HAR credentials, key in lab JS)
    for fmt, blob in out.items():
        hay = text if fmt == "pdf" else blob.decode("utf-8", "replace")
        for secret in ("token-user-a", "SECRET-HAR-BEARER", "SECRET-HAR-PASSWORD", "SECRET-HAR-TOKEN", "AKIAIOSFODNN7EXAMPLE"):
            assert secret not in hay, (fmt, secret)


def test_report_content_from_targets_is_neutralised(db, project):
    """Target-controlled strings must not become markup, formulas or script in a report."""
    from apisec.application import services as svc
    from apisec.domain.enums import Classification as C
    from apisec.domain.events import DiscoveryEvent
    from apisec.domain.scope import ScopePolicy, make_rule
    from apisec.engine.pipeline import ingest_events
    from apisec.reporting.builder import build_report
    from apisec.reporting.renderers import render

    policy = ScopePolicy(rules=(make_rule("include", "domain", "api.example.com"),))
    evil = "https://api.example.com/x/%3Cscript%3Ealert(1)%3C/script%3E?<img/src=x/onerror=alert(1)>=1&=cmd|'/c'!A1=2"
    with db.session_scope() as s:
        p = svc.get_project(s, project)
        svc.add_scope_rule(s, p, "include", "domain", "api.example.com")
        svc.add_target(s, p, "t", "https://api.example.com/")
        ingest_events(
            s,
            p.id,
            None,
            policy,
            [
                DiscoveryEvent(source="har", kind="url", classification=C.OBSERVED, method="GET", url=evil),
                DiscoveryEvent(
                    source='=HYPERLINK("http://evil")', kind="url", classification=C.OBSERVED, method="GET", url="https://api.example.com/y"
                ),
            ],
        )
        scan = svc.plan_scan(s, p, "passive")
        doc = build_report(s, scan)
        html = render("html", doc).decode()
        assert "<script>alert" not in html and "<img/src" not in html and "&lt;img/src" in html
        csv_text = render("csv", doc).decode()
        assert "\n=HYPERLINK" not in csv_text and ",=HYPERLINK" not in csv_text and "'=HYPERLINK" in csv_text
        assert json.loads(render("sarif", doc))["runs"][0]["results"] == []
        assert render("pdf", doc)[:5] == b"%PDF-"


def test_failed_scan_can_be_resumed_and_running_scan_cancelled(api, lab, monkeypatch):
    from apisec.engine import orchestrator

    h = login(api)
    base = lab_project(api, h, lab)
    real = orchestrator.EndpointValidator.validate_all

    async def boom(self, revalidate=False):
        raise RuntimeError("worker crashed")

    monkeypatch.setattr(orchestrator.EndpointValidator, "validate_all", boom)
    body = {
        "profile": "standard",
        "disable": ["crtsh", "go-crawler", "go-probe"],
        "start": True,
        "budgets": {"global_rps": 50, "per_host_rps": 20},
    }
    scan_id = api.post(f"{base}/scans", json=body, headers=h).json()["id"]
    st = wait_scan(api, h, base, scan_id)
    assert st["status"] == "failed" and "worker crashed" in st["error"]
    monkeypatch.setattr(orchestrator.EndpointValidator, "validate_all", real)
    assert api.post(f"{base}/scans/{scan_id}/resume", headers=h).json()["status"] == "queued"
    st = wait_scan(api, h, base, scan_id)
    assert st["status"] == "completed" and [a["adapter"] for a in st["adapters"]].count("apisec-crawler") == 1

    slow = api.post(f"{base}/scans", json={**body, "budgets": {"global_rps": 2, "per_host_rps": 2}}, headers=h).json()["id"]
    for _ in range(100):
        if api.get(f"{base}/scans/{slow}", headers=h).json()["status"] == "running":
            break
        time.sleep(0.05)
    assert api.post(f"{base}/scans/{slow}/cancel", headers=h).json()["cancel_requested"]
    assert wait_scan(api, h, base, slow, 30)["status"] == "cancelled"


def test_openapi_document_and_security_headers(api):
    h = login(api)
    spec = api.get("/api/v1/openapi.json").json()
    assert "NOT IMPLEMENTED" in spec["info"]["description"] and len(spec["paths"]) >= 35
    assert "/api/v1/projects/{project_id}/endpoints/{endpoint_id}" in spec["paths"]
    r = api.get("/api/v1/projects", headers=h)
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store" and r.headers["x-trace-id"]
    assert api.get("/metrics").status_code == 403


def test_scope_rule_can_be_deleted_and_is_audited(api, db):
    """Regression: the audit call used a keyword that collided with its own parameter and raised."""
    from sqlalchemy import select

    from apisec.infrastructure.db import models as m

    h = login(api)
    base = f"/api/v1/projects/{api.post('/api/v1/projects', json={'name': 'P', 'slug': 'p'}, headers=h).json()['id']}"
    rule = api.post(f"{base}/scope/rules", json={"kind": "domain", "pattern": "api.example.test"}, headers=h)
    assert rule.status_code == 201
    assert api.delete(f"{base}/scope/rules/{rule.json()['id']}", headers=h).status_code == 204
    assert api.delete(f"{base}/scope/rules/{rule.json()['id']}", headers=h).status_code == 404
    with db.session_scope() as s:
        ev = s.scalar(select(m.AuditEvent).where(m.AuditEvent.action == "scope.rule_delete"))
        assert ev.detail == {"rule_action": "include", "pattern": "api.example.test"}


def test_password_change_and_reset_revoke_other_credentials(api):
    admin = login(api)
    bob = make_user(api, admin, "bob@lab.test", "bob-original-password-1")
    other_session = login(api, "bob@lab.test", "bob-original-password-1")
    ci = api.post("/api/v1/auth/tokens", json={"name": "ci"}, headers=bob).json()["token"]
    r = api.post(
        "/api/v1/auth/password", json={"current_password": "wrong-password-xx", "new_password": "bob-new-password-22"}, headers=bob
    )
    assert r.status_code == 403
    r = api.post("/api/v1/auth/password", json={"current_password": "bob-original-password-1", "new_password": "short"}, headers=bob)
    assert r.status_code == 422
    r = api.post(
        "/api/v1/auth/password", json={"current_password": "bob-original-password-1", "new_password": "bob-new-password-22"}, headers=bob
    )
    assert r.status_code == 200 and r.json()["tokens_revoked"] == 2
    assert api.get("/api/v1/auth/me", headers=bob).status_code == 200  # the session that changed it stays valid
    for h in (other_session, {"Authorization": f"Bearer {ci}"}):
        assert api.get("/api/v1/auth/me", headers=h).status_code == 401
    assert api.post("/api/v1/auth/login", json={"email": "bob@lab.test", "password": "bob-original-password-1"}).status_code == 401
    bob2 = login(api, "bob@lab.test", "bob-new-password-22")
    uid = next(u["id"] for u in api.get("/api/v1/users", headers=admin).json() if u["email"] == "bob@lab.test")
    assert api.post(f"/api/v1/users/{uid}/password", json={"new_password": "reset-by-admin-333"}, headers=bob2).status_code == 403
    r = api.post(f"/api/v1/users/{uid}/password", json={"new_password": "reset-by-admin-333"}, headers=admin)
    assert r.status_code == 200 and r.json()["tokens_revoked"] == 2
    assert api.get("/api/v1/auth/me", headers=bob2).status_code == 401
    assert login(api, "bob@lab.test", "reset-by-admin-333")


def test_login_throttle_state_is_bounded(api, monkeypatch):
    from apisec.application import access

    monkeypatch.setattr(access, "MAX_TRACKED", 50)
    for i in range(120):
        api.post("/api/v1/auth/login", json={"email": f"nobody{i}@lab.test", "password": "x"})
    assert len(access._failures) <= 50
    for i in range(20):  # probing without a failure leaves nothing behind
        access._locked(f"probe{i}@lab.test")
    assert not any(k.startswith("probe") for k in access._failures)


def test_oversized_bodies_are_refused_before_parsing(db, monkeypatch, lab):
    from apisec.application import access
    from apisec.config import settings as settings_mod
    from apisec_api.main import create_app

    monkeypatch.setenv("APISEC_MAX_IMPORT_BYTES", "4096")
    monkeypatch.setenv("APISEC_BOOTSTRAP_ADMIN_EMAIL", ADMIN["email"])
    monkeypatch.setenv("APISEC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN["password"])
    settings_mod.reset_settings_cache()
    access.reset_throttle()
    with TestClient(create_app()) as api:
        h = login(api)
        base = lab_project(api, h, lab)
        big = b"x" * (4096 + 1024 * 1024 + 1)
        r = api.post(f"{base}/imports", data={"kind": "har"}, files={"file": ("big.har", big)}, headers=h)
        assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"

        def chunks():  # no Content-Length: counted while streaming
            for _ in range(40):
                yield b"y" * 65536

        r = api.post("/api/v1/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
        assert r.status_code == 413
        r = api.post(f"{base}/imports", data={"kind": "har"}, files={"file": ("mid.har", b"z" * 8000)}, headers=h)
        assert r.status_code == 422 and "import limit" in r.json()["error"]["message"]  # under the body cap, over the file cap
        assert api.get("/api/v1/health").status_code == 200
