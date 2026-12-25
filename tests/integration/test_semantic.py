"""Research: exact filters, uploads, attribution, and semantic search with its fallback."""

import asyncio
import json
import time
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from apisec.ai import service as ai
from apisec.ai.providers.base import Embeddings, provider_error
from apisec.domain.errors import PermissionDenied, ProviderError, ValidationFailed
from apisec.infrastructure.db import models as m
from apisec.infrastructure.db.base import Base
from apisec.intelligence import semantic
from apisec.intelligence import service as research
from apisec.intelligence.connectors.base import RawResearch
from apisec.intelligence.connectors.local_export import prose

EXPORT = [
    {
        "id": "1",
        "title": "Order IDOR",
        "description": "Read any order",
        "weakness": "CWE-639",
        "severity": "high",
        "url": "https://x.test/1",
    },
    {"id": "2", "title": "Verbose errors", "description": "Leaks a stack trace", "weakness": "CWE-200", "severity": "low"},
    {"id": "3", "title": "Bad parsing", "description": "Weak input checks", "weakness": "CWE-20", "severity": "low"},
]


def run(coro):
    return asyncio.run(coro)


def ingest(s):
    return research.import_export(s, json.dumps(EXPORT).encode(), "admin", acknowledged=True, attribution="Lab export")


class FakeEmbedder:
    """Two dimensions: how much a text is about orders, and how much about errors."""

    def __init__(self):
        self.calls, self.fail = [], False

    async def embed(self, texts, model):
        self.calls.append(texts)
        if self.fail:
            raise provider_error("emb: HTTP 500", status=500)
        return Embeddings([[1.0 + 9 * ("order" in t.lower()), 1.0 + 9 * ("error" in t.lower())] for t in texts], model, 10)


def test_upload_needs_confirmation_and_keeps_attribution(db):
    with db.session_scope() as s:
        with pytest.raises(PermissionDenied):
            research.import_export(s, json.dumps(EXPORT).encode(), "admin", acknowledged=False)
        with pytest.raises(ValidationFailed):
            research.import_export(s, b'{"reports": []}', "admin", acknowledged=True)
        assert ingest(s)["created"] == 3 and ingest(s)["created"] == 0
        k = research.search(s, "idor")[1][0]
        assert research.attribution(s, k)[0]["attribution"] == "Lab export"
        assert [r["status"] for r in research.sync_runs(s, source="local-export")] == ["completed"] * 2
        # an upload does not authorise reading files from the server's disk
        source = next(r for r in research.ensure_sources(s) if r.key == "local-export")
        assert source.authorization_acknowledged is False


def test_cwe_filter_matches_whole_identifiers(db):
    with db.session_scope() as s:
        ingest(s)
        s.flush()
        assert [k.title for k in research.search(s, cwe="CWE-20")[1]] == ["Bad parsing"]
        assert [k.title for k in research.search(s, cwe="cwe-200")[1]] == ["Verbose errors"]
        assert research.overview(s)["total"] == 3 and research.overview(s)["severity"] == {"high": 1, "low": 2}
        rows = list(s.scalars(select(m.VulnerabilityKnowledge)))
        rows[0].severity, rows[1].severity = "", "unknown"  # sources write "not given" in both ways
        s.flush()
        assert research.overview(s)["severity"]["unknown"] == 2 and research.search(s, severity="unknown")[0] == 2


def test_semantic_search_index_and_failure_history(db, monkeypatch):
    fake = FakeEmbedder()
    monkeypatch.setattr(ai, "build_provider", lambda row: fake)
    with db.session_scope() as s:
        ingest(s)
        assert semantic.status(s)["available"] is False
        with pytest.raises(ValidationFailed, match="embedding model"):
            run(semantic.search(s, "u", "orders"))
        ai.set_provider(s, "t", "emb", kind="ollama", model="llama3", config={"embedding_model": "nomic"})
        assert run(semantic.index(s, "admin"))["embedded"] == 3
        assert run(semantic.index(s, "admin"))["embedded"] == 0  # unchanged text is not sent again
        hits = run(semantic.search(s, "u", "order access token=abcdef0123456789abcdef", limit=2))
        assert hits[0][0].title == "Order IDOR" and hits[0][1] > hits[1][1]
        assert "abcdef0123456789" not in fake.calls[-1][0]  # the query is redacted before it leaves
        assert semantic.status(s)["indexed"] == 3
        fake.fail = True
    with pytest.raises(ProviderError), db.session_scope() as s:
        run(semantic.search(s, "u", "orders"))
    with db.session_scope() as s:
        assert ai.executions(s, task="research_embedding", status="error")[0] == 1  # survives the rollback
        assert s.query(m.KnowledgeEmbedding).count() == 3


# ---- what leaves, and what an index run leaves behind ------------------------------------------
def public(s, key="CVE-2026-1111", **kw):
    source = next(r for r in research.ensure_sources(s) if r.key == "github-advisories")
    item = {
        "external_id": f"GHSA-{key}",
        "title": f"Public {key}",
        "url": "https://github.com/advisories/x",
        "summary": "",
        "cve_ids": [key],
        **kw,
    }
    research.store_items(s, source, [RawResearch(**item)])
    return s.scalar(select(m.VulnerabilityKnowledge).where(m.VulnerabilityKnowledge.dedup_key == key))


def test_private_reports_stay_away_from_a_remote_embedder(db, monkeypatch):
    monkeypatch.setenv("K", "v")
    fake = FakeEmbedder()
    monkeypatch.setattr(ai, "build_provider", lambda row: fake)
    with db.session_scope() as s:
        ingest(s)
        public(s, summary="Contact reporter@corp.example, header Authorization: Bearer abcdef0123456789abcdef")
        ai.set_provider(s, "t", "cloud", kind="openai_compatible", model="x", base_url="https://ai.example.test/v1", key_env="K",
                        config={"embedding_model": "e"})  # fmt: skip
        out = run(semantic.index(s, "admin"))
        assert (out["embedded"], out["withheld"], out["entries"], out["indexed"], out["remaining"]) == (1, 3, 1, 1, 0)
        assert len(fake.calls) == 1 and [t[:6] for t in fake.calls[0]] == ["Public"]
        assert "reporter@corp.example" not in fake.calls[0][0] and "abcdef0123456789" not in fake.calls[0][0]
        rec = ai.executions(s, task="research_embedding")[1][0]
        assert sum(rec["redaction_counts"].values()) == 2 and rec["input_tokens"] == 10
        # a provider on this network may see them
        ai.set_provider(s, "t", "cloud", kind="ollama", model="x", config={"embedding_model": "e"})
        out = run(semantic.index(s, "admin"))
        assert (out["embedded"], out["withheld"], out["entries"]) == (4, 0, 4)


def test_public_entry_with_text_from_a_private_report_counts_as_private(db):
    with db.session_scope() as s:
        k = public(s)
        assert k.summary == "" and research.private_ids(s) == set()
        export = [{"id": "9", "title": "Same bug, CVE-2026-1111", "summary": "Details only the programme knows."}]
        research.import_export(s, json.dumps(export).encode(), "admin", acknowledged=True)
        assert k.summary.startswith("Details only") and research.private_ids(s) == {k.id}
        assert {a["source"] for a in research.attribution(s, k)} == {"github-advisories", "local-export"}


def test_interrupted_indexing_keeps_finished_batches_and_goes_on(db, monkeypatch):
    monkeypatch.setattr(semantic, "BATCH", 1)

    class Flaky(FakeEmbedder):
        async def embed(self, texts, model):
            self.fail = len(self.calls) == 1  # the second request
            if len(self.calls) == 2:
                with db.session_scope() as other:  # someone else stores the same entry meanwhile: nothing may be locked
                    k = other.scalar(select(m.VulnerabilityKnowledge).where(m.VulnerabilityKnowledge.title == "Verbose errors"))
                    other.add(m.KnowledgeEmbedding(knowledge_id=k.id, model=tag, dimensions=2, vector=[1.0, 1.0], content_hash="old"))
            return await super().embed(texts, model)

    fake = Flaky()
    monkeypatch.setattr(ai, "build_provider", lambda row: fake)
    with db.session_scope() as s:
        ingest(s)
        for i, k in enumerate(s.scalars(select(m.VulnerabilityKnowledge).order_by(m.VulnerabilityKnowledge.dedup_key))):
            k.published_at = datetime(2026, 1, 3 - i, tzinfo=UTC)  # indexed in this order: 1, 2, 3
        tag = semantic._tag(ai.set_provider(s, "t", "emb", kind="ollama", model="x", config={"embedding_model": "e"}), "e")
    with pytest.raises(ProviderError), db.session_scope() as s:
        run(semantic.index(s, "admin"))
    with db.session_scope() as s:
        assert semantic.status(s)["indexed"] == 1
        assert run(semantic.index(s, "admin"))["embedded"] == 2  # only what was missing
        assert semantic.status(s)["indexed"] == 3 and s.query(m.KnowledgeEmbedding).filter_by(content_hash="old").count() == 0
        assert [r["status"] for r in ai.executions(s, task="research_embedding")[1]].count("error") == 1


@pytest.mark.parametrize("vectors", [[[0.0, 0.0]], [[float("nan"), 1.0]], [[float("inf"), 1.0]]])
def test_unusable_vectors_are_refused_and_recorded(db, monkeypatch, vectors):
    class Odd:
        async def embed(self, texts, model):
            return Embeddings(vectors * len(texts), model, None)

    monkeypatch.setattr(ai, "build_provider", lambda row: Odd())
    with db.session_scope() as s:
        ingest(s)
        ai.set_provider(s, "t", "emb", kind="ollama", model="x", config={"embedding_model": "e"})
        with pytest.raises(ValidationFailed, match="not comparable"):
            run(semantic.index(s, "admin"))
        assert semantic.status(s)["indexed"] == 0 and ai.executions(s, status="error")[0] == 1


# ---- report exports ----------------------------------------------------------------------------
def load(s, rows):
    return research.import_export(s, json.dumps(rows).encode(), "admin", acknowledged=True)


def test_export_shapes_ids_and_characters(db):
    with db.session_scope() as s:
        assert load(s, {"data": {"id": 5, "attributes": {"title": "One report"}}})["created"] == 1
        long = [{"id": "x" * 400 + end, "title": f"Long {end}"} for end in "ab"]
        assert load(s, long)["created"] == 2  # ids that differ only at the end are different reports
        assert load(s, long)["unchanged"] == 2
        assert load(s, [{**long[0], "summary": "now with text"}])["updated"] == 1
        odd = [{"id": "n\x00\ud800", "title": "Nul\x00 and \udfff half", "summary": "a\x00b\ud800", "url": "https://x.test/\x00"}]
        assert load(s, odd)["created"] == 1 and load(s, odd)["unchanged"] == 1
        for row in s.scalars(select(m.ResearchDocument)):
            assert len(row.external_id) <= 300
            for value in (row.external_id, row.title, row.summary, row.url):
                assert "\x00" not in value and value.encode() is not None
        for i, given in enumerate(["High ", "moderate", "P1", None, 7, {"rating": "high"}, ["low"]]):
            load(s, [{"id": f"sev{i}", "title": f"Severity {i}", "severity": given}])
        found = {k.title: k.severity for k in s.scalars(select(m.VulnerabilityKnowledge)) if k.title.startswith("Severity")}
        assert list(dict(sorted(found.items())).values()) == ["high", "medium", "", "", "", "", ""]


def test_export_over_the_limit_is_refused_whole(db, monkeypatch):
    rows = [{"id": i, "title": f"r{i}"} for i in range(1, 5)]
    with db.session_scope() as s:
        for extra in ([], [{"no": "title"}, "text"]):  # unusable rows at the start must not hide the excess
            with pytest.raises(ValidationFailed, match="more than 3 reports"):
                research.import_export(s, json.dumps(extra + rows).encode(), "a", acknowledged=True, limit=3)
        assert s.scalar(select(m.VulnerabilityKnowledge)) is None
        assert research.import_export(s, json.dumps(rows[:3]).encode(), "a", acknowledged=True, limit=3)["created"] == 3


def test_report_bodies_code_and_secrets_are_not_stored(db):
    row = {
        "id": "1", "title": "Leak of token=abcd1234efgh in orders", "url": "https://x.test/r?token=abcd1234efgh",
        "vulnerability_information": "BODYTEXT step one. Affects CVE-2026-4242 and CWE-639.",
        "summary": ("Orders can be read.\r\n```\nFENCED\n```\nUse `INLINE` here.\n$ SHELLLINE\ncurl https://x.test \\\n  -H 'Cookie: CONTINUED'\n"
                    "GET /RAWREQUEST HTTP/1.1\r\nHost: x.test\r\nCookie: sid=RAWCOOKIE\r\n\r\n<pre>PREBLOCK</pre>Upgrade soon. Mail a@corp.example"),
    }  # fmt: skip
    with db.session_scope() as s:
        load(s, [row])
    with db.session_scope() as s:
        k = s.scalar(select(m.VulnerabilityKnowledge))
        assert k.dedup_key == "CVE-2026-4242" and k.cwe_ids == ["CWE-639"]
        assert k.summary == "Orders can be read. Use here. Upgrade soon. Mail [REDACTED]"
    with db.get_engine().connect() as c:
        raw = "".join(str(tuple(r)) for t in Base.metadata.sorted_tables for r in c.execute(t.select()))
    for gone in ("BODYTEXT", "FENCED", "INLINE", "SHELLLINE", "CONTINUED", "RAWREQUEST", "RAWCOOKIE", "PREBLOCK", "abcd1234", "a@corp"):
        assert gone not in raw, gone


def test_prose_stays_fast_on_hostile_text():
    started = time.monotonic()
    for text in ("\n" * 200_000, " \n" * 100_000, "`" * 200_000, "<pre" * 50_000, "a:\n" * 60_000, "GET " * 50_000, "curl \\\n" * 30_000):
        prose(text)
    assert time.monotonic() - started < 5


def test_storing_in_batches_gives_what_storing_one_by_one_gives(db, monkeypatch):
    """The same report twice, the same vulnerability under several reports, and a changed report, within a batch and across."""
    from sqlalchemy import delete, event

    rows = [
        {"id": i % 45, "title": f"Report {i % 45}", "summary": f"Text {i // 50} CVE-2026-{1000 + i % 45 % 17}" if i % 3 else ""}
        for i in range(1, 121)
    ]
    ran = []
    event.listen(db.get_engine(), "before_cursor_execute", lambda *a: ran.append(a[2]))

    def stored(batch):
        monkeypatch.setattr(research, "STORE_BATCH", batch)
        with db.session_scope() as s:
            for t in (m.ResearchReference, m.VulnerabilityKnowledge, m.ResearchDocument):
                s.execute(delete(t))
            ran.clear()
            counts = [load(s, part) for part in (rows[:100], rows[100:], rows[100:])]
            statements = len(ran)
            names = {d.id: d.external_id for d in s.scalars(select(m.ResearchDocument))}
            entries = {k.dedup_key: (k.title, k.summary, k.cve_ids, k.severity, k.search_text, names[k.document_id], len(k.references))
                       for k in s.scalars(select(m.VulnerabilityKnowledge))}  # fmt: skip
        return [{x: c[x] for x in ("created", "updated", "deduplicated", "unchanged")} for c in counts], entries, statements

    one, many = stored(1), stored(200)
    assert one[:2] == many[:2] and one[0][0]["deduplicated"] and one[0][0]["updated"] and one[0][2]["unchanged"]
    assert many[2] < one[2] / 4


def test_stored_vectors_keep_single_precision(db, monkeypatch):
    class Long:
        async def embed(self, texts, model):
            return Embeddings([[0.12345678901234567, -1.2345678901234567e-05]] * len(texts), model, None)

    monkeypatch.setattr(ai, "build_provider", lambda row: Long())
    with db.session_scope() as s:
        ingest(s)
        ai.set_provider(s, "t", "emb", kind="ollama", model="x", config={"embedding_model": "e"})
        run(semantic.index(s, "admin"))
        assert s.scalar(select(m.KnowledgeEmbedding.vector).limit(1)) == [0.1234568, -1.234568e-05]
        assert [score for _, score in run(semantic.search(s, "anything", "admin"))] == [1.0, 1.0, 1.0]


def test_private_report_adds_nothing_to_a_public_entry(db):
    with db.session_scope() as s:
        k = public(s, summary="Published text.", severity="low")
        before = research.knowledge_dict(k, full=True)
        load(s, [{"id": "h1", "title": "CVE-2026-1111 at Client X", "summary": "Client X runs it. CWE-639", "severity": "critical",
                  "url": "https://reports.example.test/client-x/1"}])  # fmt: skip
        s.expire_all()
        after = research.knowledge_dict(s.get(m.VulnerabilityKnowledge, k.id), full=True)
        assert {n: v for n, v in after.items() if n != "updated_at"} == {n: v for n, v in before.items() if n != "updated_at"}
        assert k.id not in research.private_ids(s)


def test_private_entry_is_summarised_only_by_a_local_provider(db, monkeypatch):
    asked = []
    monkeypatch.setenv("GW_KEY", "k")

    class Fake(ai.PROVIDER_KINDS["openai_compatible"]):
        async def complete(self, **kw):
            asked.append(self.spec.key)
            return ai.Completion("{}", "m", 1, 1)

    monkeypatch.setitem(ai.PROVIDER_KINDS, "openai_compatible", Fake)
    with db.session_scope() as s:
        load(s, [{"id": "h1", "title": "Private report"}])
        k = s.scalar(select(m.VulnerabilityKnowledge))
        ai.set_provider(
            s, "t", "far", kind="openai_compatible", model="m", base_url="https://gw.example.test/v1", key_env="GW_KEY", priority=0
        )
        with pytest.raises(ValidationFailed, match="private import"):
            run(ai.extract_research(s, k, "t"))
        assert asked == []
        ai.set_provider(s, "t", "near", kind="openai_compatible", model="m", base_url="http://127.0.0.1:9/v1", priority=1)
        result = run(ai.extract_research(s, k, "t"))
        assert asked == ["near"] and [a["provider"] for a in result["attempts"]] == ["near"]


def test_call_history_does_not_quote_a_rejected_reply(db, monkeypatch):
    class Fake(ai.PROVIDER_KINDS["openai_compatible"]):
        async def complete(self, **kw):
            return ai.Completion(json.dumps({"root_cause": 5, "SENTINEL": "SENTINEL"}), "m", 1, 1)

    monkeypatch.setitem(ai.PROVIDER_KINDS, "openai_compatible", Fake)
    with db.session_scope() as s:
        k = public(s)
        ai.set_provider(s, "t", "near", kind="openai_compatible", model="m", base_url="http://127.0.0.1:9/v1")
        result = run(ai.extract_research(s, k, "t"))
        assert result["status"] == "failed" and "schema" in result["attempts"][0]["error"]
        assert "SENTINEL" not in json.dumps(ai.executions(s)[1], default=str) + json.dumps(result["attempts"])


def test_single_report_link_credentials_and_whole_file_sync(db, monkeypatch, tmp_path):
    with db.session_scope() as s:
        load(s, {"id": "one", "title": "Bare report", "url": "https://user:pw@reports.example.test/1?token=SENTINEL#SENTINEL"})
        k = s.scalar(select(m.VulnerabilityKnowledge))
        assert [r.url for r in k.references] == ["https://reports.example.test/1"]
        export = tmp_path / "export.json"
        export.write_text(json.dumps([{"id": str(i), "title": f"Report {i}"} for i in range(150)]))
        research.configure_source(s, "local-export", "t", enabled=True, acknowledge=True, config={"path": str(export)})
        assert run(research.sync_source(s, "local-export", "t", 20))["fetched"] == 150  # not cut to a page
        monkeypatch.setattr(research, "IMPORT_LIMIT", 100)
        refused = run(research.sync_source(s, "local-export", "t"))
        assert refused["status"] == "failed" and "more than 100" in refused["error"]
