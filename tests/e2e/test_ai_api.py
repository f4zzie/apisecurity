"""AI over the REST API and CLI: administrator-only configuration, project RBAC, opt-out."""

import json

from sqlalchemy import select

from apisec.ai import service as ai
from apisec.infrastructure.db import models as m
from tests.e2e.test_api import api, login, make_user  # noqa: F401 - `api` is a fixture
from tests.e2e.test_cli import cli
from tests.integration.test_ai import GOOD, REF, Fake, add_endpoints

OLLAMA = {"kind": "ollama", "model": "llama3"}


def test_ai_api_rbac_opt_out_and_review(api, db, monkeypatch):  # noqa: F811
    admin = login(api)
    alice = make_user(api, admin, "alice@lab.test")
    viewer = make_user(api, admin, "viewer@lab.test")
    for path in ("/api/v1/ai/tasks", "/api/v1/ai/providers", "/api/v1/ai/usage", "/api/v1/ai/reviews"):
        assert api.get(path).status_code == 401
    assert [t["name"] for t in api.get("/api/v1/ai/tasks", headers=alice).json() if t["status"] == "available"] == [
        "endpoint_analysis",
        "research_extraction",
    ]
    # configuration is administrator-only
    assert api.put("/api/v1/ai/providers/local", json=OLLAMA, headers=alice).status_code == 403
    assert (
        api.get("/api/v1/ai/providers", headers=alice).status_code == 403 and api.get("/api/v1/ai/usage", headers=alice).status_code == 403
    )
    r = api.put("/api/v1/ai/providers/claude", json={"kind": "anthropic", "key_env": "sk-ant-api03-not-a-name"}, headers=admin)
    assert r.status_code == 422 and "NAME of an environment variable" in r.json()["error"]["message"]
    assert api.put("/api/v1/ai/providers/x", json={**OLLAMA, "api_key": "v"}, headers=admin).status_code == 422
    assert api.put("/api/v1/ai/providers/x", json={**OLLAMA, "base_url": "http://169.254.169.254"}, headers=admin).status_code == 422
    assert api.put("/api/v1/ai/providers/local", json=OLLAMA, headers=admin).json()["base_url"] == "http://127.0.0.1:11434"
    assert [p["key"] for p in api.get("/api/v1/ai/providers", headers=admin).json()] == ["local"]

    pid = api.post("/api/v1/projects", json={"name": "Lab", "slug": "lab"}, headers=alice).json()["id"]
    base = f"/api/v1/projects/{pid}"
    assert api.put(f"{base}/members", json={"email": "viewer@lab.test", "role": "viewer"}, headers=alice).status_code == 200
    assert api.post(f"{base}/ai/endpoint-analysis", headers=alice).status_code == 422  # no endpoints yet
    with db.session_scope() as s:
        project_uuid = s.scalar(select(m.Project.id))
    add_endpoints(db, project_uuid)
    fake = Fake({"local": [{"groups": [{"name": "Orders", "description": "d", "endpoint_refs": ["e2"]}], "notes": []}] * 2})
    monkeypatch.setattr(ai, "build_provider", fake.build)
    assert api.post(f"{base}/ai/endpoint-analysis", headers=viewer).status_code == 403
    assert api.put(f"{base}/ai/opt-out", json={"opt_out": True}, headers=viewer).status_code == 403
    assert api.put(f"{base}/ai/opt-out", json={"opt_out": True}, headers=alice).json() == {"ai_opt_out": True}
    r = api.post(f"{base}/ai/endpoint-analysis", headers=alice)
    assert r.status_code == 403 and "opted out" in r.json()["error"]["message"] and fake.calls == []
    api.put(f"{base}/ai/opt-out", json={"opt_out": False}, headers=alice)
    r = api.post(f"{base}/ai/endpoint-analysis", headers=alice).json()
    assert r["status"] == "completed" and r["review"]["status"] == "suggestion"
    rid = r["review"]["id"]
    listed = api.get(f"{base}/ai/reviews", headers=viewer).json()
    assert [x["id"] for x in listed["items"]] == [rid] and listed["ai_opt_out"] is False
    assert api.post(f"{base}/ai/reviews/{rid}/decision", json={"accept": True}, headers=viewer).status_code == 403
    # another project cannot see or decide this suggestion
    other = api.post("/api/v1/projects", json={"name": "Other", "slug": "other"}, headers=admin).json()["id"]
    assert api.get(f"/api/v1/projects/{other}/ai/reviews", headers=admin).json()["items"] == []
    assert api.post(f"/api/v1/projects/{other}/ai/reviews/{rid}/decision", json={"accept": True}, headers=admin).status_code == 404
    assert api.post(f"/api/v1/ai/reviews/{rid}/decision", json={"accept": True}, headers=admin).status_code == 404
    assert api.get(f"/api/v1/projects/{other}/ai/reviews", headers=alice).status_code in (403, 404)
    assert api.post(f"{base}/ai/reviews/{rid}/decision", json={"accept": False}, headers=alice).json()["status"] == "rejected"
    assert api.post(f"{base}/ai/reviews/{rid}/decision", json={"accept": True}, headers=alice).status_code == 422
    usage = api.get("/api/v1/ai/usage", headers=admin).json()
    assert usage["totals"][0]["calls"] == 1 and usage["recent"][0]["actor"] == "alice@lab.test"
    # a provider failure is reported in the body, and the attempt is still recorded
    fake.script["local"] = [ai.ProviderError("local: HTTP 401")]
    r = api.post(f"{base}/ai/endpoint-analysis", headers=alice)
    assert r.status_code == 200 and r.json()["status"] == "failed" and r.json()["review"] is None
    assert sum(t["calls"] for t in api.get("/api/v1/ai/usage", headers=admin).json()["totals"]) == 2
    assert api.delete("/api/v1/ai/providers/local", headers=alice).status_code == 403
    assert api.delete("/api/v1/ai/providers/local", headers=admin).status_code == 204
    assert api.post(f"{base}/ai/endpoint-analysis", headers=alice).status_code == 422  # no provider configured


def test_research_extraction_api_is_administrator_only(api, db, monkeypatch):  # noqa: F811
    admin = login(api)
    alice = make_user(api, admin, "alice@lab.test")
    with db.session_scope() as s:
        k = m.VulnerabilityKnowledge(dedup_key="CVE-2026-11111", title="Order IDOR", summary="Orders readable.", cve_ids=["CVE-2026-11111"],
                                     ghsa_ids=[], cwe_ids=["CWE-639"], owasp=[], technologies=[], affected_versions=[])  # fmt: skip
        s.add(k)
        s.flush()
        k.references.append(m.ResearchReference(knowledge_id=k.id, url=REF, kind="source"))
        kid = str(k.id)
    api.put("/api/v1/ai/providers/local", json=OLLAMA, headers=admin)
    monkeypatch.setattr(ai, "build_provider", Fake({"local": [GOOD]}).build)
    assert api.post(f"/api/v1/research/knowledge/{kid}/ai-extraction", headers=alice).status_code == 403
    assert api.post("/api/v1/research/knowledge/nope/ai-extraction", headers=admin).status_code == 404
    r = api.post(f"/api/v1/research/knowledge/{kid}/ai-extraction", headers=admin).json()
    assert r["status"] == "completed"
    rid = api.get("/api/v1/ai/reviews", headers=admin).json()[0]["id"]
    assert rid == r["review"]["id"] and api.get("/api/v1/ai/reviews", headers=alice).status_code == 403
    assert api.post(f"/api/v1/ai/reviews/{rid}/decision", json={"accept": True}, headers=admin).json()["status"] == "accepted"
    assert api.get(f"/api/v1/research/knowledge/{kid}", headers=alice).json()["executable"] is False


def test_ai_cli(db, project, monkeypatch):
    assert [t["name"] for t in cli("ai", "tasks") if t["status"] == "available"] == ["endpoint_analysis", "research_extraction"]
    cli("ai", "provider-set", "claude", "--kind", "anthropic", code=2)  # needs --key-env
    cli("ai", "provider-set", "local", "--kind", "ollama", "--model", "llama3", "--price-in", "0.5", code=2)  # one price alone is refused
    cli("ai", "provider-set", "local", "--kind", "ollama", "--model", "llama3", "--price-in", "0.5", "--price-out", "0")
    rows = cli("ai", "providers")
    assert rows[0]["key"] == "local" and rows[0]["config"] == {"price_in_per_mtok": 0.5, "price_out_per_mtok": 0.0}
    cli("ai", "analyze-endpoints", "lab", code=2)  # no endpoints
    add_endpoints(db, project)
    fake = Fake({"local": [{"groups": [], "notes": [{"endpoint_refs": ["e1"], "note": "n"}]}, ai.ProviderError("local: HTTP 500")]})
    monkeypatch.setattr(ai, "build_provider", fake.build)
    r = cli("ai", "analyze-endpoints", "lab")
    rid = r["review"]["id"]
    cli("ai", "analyze-endpoints", "lab", code=5)  # provider failed: non-zero exit for CI
    assert [x["id"] for x in cli("ai", "reviews", "--project", "lab")] == [rid] and cli("ai", "reviews") == []
    cli("ai", "decide", rid, "--accept", code=3)  # project suggestion needs --project
    assert cli("ai", "decide", rid, "--accept", "--project", "lab")["status"] == "accepted"
    assert json.dumps(cli("ai", "usage")["totals"]).count('"calls"') == 2
    cli("ai", "provider-remove", "local")
    cli("ai", "provider-remove", "local", code=3)
