"""Research ingestion: normalise, de-duplicate, classify, search. Nothing ingested is executed."""

import asyncio
import json
from pathlib import Path

import pytest
from sqlalchemy import func, select

from apisec.domain.errors import PermissionDenied, ValidationFailed
from apisec.infrastructure.db import models as m
from apisec.intelligence import service as research
from apisec.intelligence.classify import extract_ids, owasp_categories
from apisec.intelligence.connectors.github_advisories import parse_advisory

FX = Path(__file__).parents[1] / "fixtures" / "research"


class FakeBroker:
    def __init__(self, status=200):
        self.status, self.calls = status, []

    async def get(self, url, **kw):
        self.calls.append((url, kw))

        class R:
            status = self.status

            @staticmethod
            def json():
                return json.loads((FX / "github-advisories.json").read_text())

        return R()


def sync(db, key="github-advisories", broker=None, limit=50):
    with db.session_scope() as s:
        return asyncio.run(research.sync_source(s, key, "tester", limit, broker=broker or FakeBroker()))


def test_classification_and_id_extraction():
    assert owasp_categories(["CWE-639"]) == ["API1:2023"] and owasp_categories(["cwe-918", "CWE-287"]) == ["API2:2023", "API7:2023"]
    assert owasp_categories([], "an IDOR in the REST API with missing rate limit") == ["API1:2023", "API4:2023"]
    assert owasp_categories(["CWE-122"], "heap overflow in an image parser") == []
    ids = extract_ids("see cve-2026-11111 and GHSA-aaaa-bbbb-cccc (CWE-639, cwe-79)")
    assert ids == {"cve": ["CVE-2026-11111"], "ghsa": ["GHSA-aaaa-bbbb-cccc"], "cwe": ["CWE-79", "CWE-639"]}


def test_parse_advisory_keeps_a_summary_not_the_full_report():
    rows = json.loads((FX / "github-advisories.json").read_text())
    a = parse_advisory(rows[0])
    assert a.external_id == "GHSA-aaaa-bbbb-cccc" and a.cve_ids == ["CVE-2026-11111"] and a.cwe_ids == ["CWE-639"]
    assert a.technologies == ["npm:example-api"] and a.remediation == "Upgrade: npm:example-api >= 2.4.1" and len(a.summary) <= 700
    assert a.attribution == "GitHub Advisory Database" and a.published_at.year == 2026
    assert parse_advisory(rows[1]).affected_versions[0]["first_patched"] == "1.9.0"
    assert parse_advisory(rows[3]) is None


def test_sync_stores_dedupes_classifies_and_records_the_run(db, tmp_path):
    broker = FakeBroker()
    r = sync(db, broker=broker)
    assert (r["status"], r["fetched"], r["created"], r["deduplicated"]) == ("completed", 3, 3, 0)
    url, kw = broker.calls[0]
    assert url == "https://api.github.com/advisories" and kw["params"]["type"] == "reviewed" and "Authorization" not in kw["headers"]
    r2 = sync(db)
    assert (r2["created"], r2["updated"], r2["unchanged"]) == (0, 0, 3)  # idempotent
    export = tmp_path / "export.json"
    export.write_text(
        json.dumps(
            [
                {
                    "id": "h1-77",
                    "attributes": {
                        "title": "Order IDOR, same bug as CVE-2026-11111",
                        "severity": "high",
                        "vulnerability_information": "Details CWE-639. Proof of concept: curl ... | sh",
                        "disclosed_at": "2026-10-05T00:00:00Z",
                    },
                },
                {"id": "h1-78", "attributes": {"title": "Unrelated private report", "weakness": "CWE-287"}},
            ]
        )
    )
    with db.session_scope() as s:
        with pytest.raises(PermissionDenied, match="acknowledge"):  # private-capable source: fail closed
            asyncio.run(research.sync_source(s, "local-export", "tester"))
        with pytest.raises(ValidationFailed):
            research.configure_source(s, "local-export", "tester", config={"api_token": "secret-value"})
        with pytest.raises(ValidationFailed, match="APISEC_"):
            research.configure_source(s, "github-advisories", "tester", config={"token_env": "APISEC_SECRET_KEY"})
        research.configure_source(s, "local-export", "tester", enabled=True, acknowledge=True, config={"path": str(export)})
    r3 = sync(db, "local-export")
    assert (r3["fetched"], r3["created"], r3["deduplicated"]) == (2, 1, 1)
    with db.session_scope() as s:
        assert s.scalar(select(func.count()).select_from(m.VulnerabilityKnowledge)) == 4
        assert s.scalar(select(func.count()).select_from(m.ResearchDocument)) == 5
        k = s.scalar(select(m.VulnerabilityKnowledge).where(m.VulnerabilityKnowledge.dedup_key == "CVE-2026-11111"))
        assert k.owasp == ["API1:2023"] and k.ghsa_ids == ["GHSA-aaaa-bbbb-cccc"] and k.state == "reported" and k.severity == "high"
        assert {r.source_key for r in k.references} == {"github-advisories"} and len(k.references) == 3
        doc = s.get(m.ResearchDocument, k.document_id)
        assert doc.license == "CC-BY-4.0" and doc.attribution == "GitHub Advisory Database" and len(doc.content_hash) == 64
        runs = research.sync_runs(s)
        assert [x["status"] for x in runs] == ["completed"] * 3 and runs[0]["source"] == "local-export"
        assert (
            s.scalar(select(func.count()).select_from(m.TestProposal)) == 0 and s.scalar(select(func.count()).select_from(m.TestCase)) == 0
        )
        d = research.knowledge_dict(k, full=True)
        assert d["executable"] is False and d["note"].startswith("Reference material only")
        assert d["api_relevant"] is True and d["references"][0]["source"] == "github-advisories"


def test_search_filters(db):
    sync(db)
    with db.session_scope() as s:

        def keys(*a, **kw):
            return [k.dedup_key for k in research.search(s, *a, **kw)[1]]

        assert keys("idor orders") == ["CVE-2026-11111"]
        assert keys("ssrf") == ["GHSA-dddd-eeee-ffff"]
        assert keys(owasp="API7:2023") == ["GHSA-dddd-eeee-ffff"] and keys(cwe="cwe-639") == ["CVE-2026-11111"]
        assert keys(severity="critical") == ["GHSA-dddd-eeee-ffff"] and keys(technology="hooklib") == ["GHSA-dddd-eeee-ffff"]
        assert keys("nothing-matches-this") == [] and len(keys()) == 3
        assert keys()[0] == "CVE-2026-11111"  # newest first
        rows = {k.dedup_key: research.knowledge_dict(k) for k in research.search(s)[1]}
        assert rows["CVE-2026-33333"]["api_relevant"] is False and rows["CVE-2026-11111"]["api_relevant"] is True


def test_failed_sync_is_recorded_not_raised(db):
    r = sync(db, broker=FakeBroker(status=403))
    assert r["status"] == "failed" and "rate limit" in r["error"] and r["created"] == 0
    with db.session_scope() as s:
        assert research.sync_runs(s)[0]["status"] == "failed"
        with pytest.raises(Exception):
            asyncio.run(research.sync_source(s, "hackerone-hacktivity", "t"))
    assert "hackerone-hacktivity" in research.NOT_IMPLEMENTED_SOURCES


def test_research_api_requires_admin_to_sync(db, monkeypatch):
    from fastapi.testclient import TestClient

    from apisec.application import access
    from apisec.config import settings as settings_mod
    from apisec_api.main import create_app

    monkeypatch.setenv("APISEC_BOOTSTRAP_ADMIN_EMAIL", "admin@lab.test")
    monkeypatch.setenv("APISEC_BOOTSTRAP_ADMIN_PASSWORD", "correct-horse-battery-1")
    settings_mod.reset_settings_cache()
    access.reset_throttle()
    sync(db)
    with TestClient(create_app()) as api:
        assert api.get("/api/v1/research/knowledge").status_code == 401
        admin = {
            "Authorization": "Bearer "
            + api.post("/api/v1/auth/login", json={"email": "admin@lab.test", "password": "correct-horse-battery-1"}).json()["token"]
        }
        api.post("/api/v1/users", json={"email": "u@lab.test", "password": "another-long-password-1"}, headers=admin)
        user = {
            "Authorization": "Bearer "
            + api.post("/api/v1/auth/login", json={"email": "u@lab.test", "password": "another-long-password-1"}).json()["token"]
        }
        assert api.post("/api/v1/research/sources/github-advisories/sync", json={}, headers=user).status_code == 403
        assert api.put("/api/v1/research/sources/local-export", json={"acknowledge_authorization": True}, headers=user).status_code == 403
        src = api.get("/api/v1/research/sources", headers=user).json()
        assert {x["key"] for x in src["sources"]} == {"github-advisories", "local-export"} and "bugcrowd-crowdstream" in src[
            "not_implemented"
        ]
        hits = api.get("/api/v1/research/knowledge?q=ssrf", headers=user).json()
        assert hits["total"] == 1 and hits["items"][0]["owasp"] == ["API7:2023"]
        full = api.get(f"/api/v1/research/knowledge/{hits['items'][0]['id']}", headers=user).json()
        assert full["executable"] is False and full["references"][0]["url"].startswith("https://github.com/advisories/")
        assert api.get("/api/v1/research/knowledge/not-a-uuid", headers=user).status_code == 404


@pytest.mark.parametrize(
    ("raised", "error"), [(ValueError("odd reply"), "could not be read (ValueError)"), (asyncio.CancelledError(), "interrupted")]
)
def test_a_sync_that_breaks_ends_as_failed_with_nothing_half_stored(db, monkeypatch, raised, error):
    """The run is committed as running before the source is asked, so every way out has to finish it."""
    real = research.store_items

    def breaks(s, source, items):
        real(s, source, items)
        raise raised

    monkeypatch.setattr(research, "store_items", breaks)
    if isinstance(raised, Exception):
        assert sync(db)["status"] == "failed"
    else:
        with pytest.raises(asyncio.CancelledError):
            sync(db)
    with db.session_scope() as s:
        run = research.sync_runs(s)[0]
        assert run["status"] == "failed" and error in run["error"] and run["finished_at"] and run["created"] == 0
        assert s.scalar(select(func.count()).select_from(m.VulnerabilityKnowledge)) == 0
        assert s.scalar(select(m.IntelligenceSource.last_sync_at).where(m.IntelligenceSource.key == "github-advisories")) is None


def test_no_lock_is_held_while_a_source_answers(db):
    class Slow(FakeBroker):
        async def get(self, url, **kw):
            with db.session_scope() as other:  # would wait for the lock and fail
                assert research.sync_runs(other)[0]["status"] == "running"
                other.add(m.AuditEvent(actor="someone", action="else"))
            return await super().get(url, **kw)

    assert sync(db, broker=Slow())["status"] == "completed"
