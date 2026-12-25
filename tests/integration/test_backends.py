"""Real PostgreSQL, Redis and S3-compatible storage. Skipped unless the service URLs are set:

APISEC_TEST_DATABASE_URL=postgresql://apisec:apisec@127.0.0.1:55432/apisec
APISEC_TEST_REDIS_URL=redis://127.0.0.1:56379/0
APISEC_TEST_S3_ENDPOINT=127.0.0.1:59000  (+ APISEC_TEST_S3_ACCESS_KEY / _SECRET_KEY)
"""

import os
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import inspect, select, text

ROOT = Path(__file__).parents[2]
PG = os.environ.get("APISEC_TEST_DATABASE_URL", "")
REDIS = os.environ.get("APISEC_TEST_REDIS_URL", "")
S3 = os.environ.get("APISEC_TEST_S3_ENDPOINT", "")


@pytest.fixture
def stack(tmp_path, monkeypatch):
    """APIsec wired to the real services, on a freshly migrated schema."""
    if not (PG and REDIS and S3):
        pytest.skip("backend service URLs not set")
    import redis as redis_lib
    from alembic import command
    from alembic.config import Config
    from cryptography.fernet import Fernet

    from apisec.config import settings as settings_mod
    from apisec.infrastructure import object_store, queue
    from apisec.infrastructure.db import session as db_session

    monkeypatch.setenv("APISEC_DATABASE_URL", PG)
    monkeypatch.setenv("APISEC_REDIS_URL", REDIS)
    monkeypatch.setenv("APISEC_OBJECT_STORE", "s3")
    monkeypatch.setenv("APISEC_S3_ENDPOINT", S3)
    monkeypatch.setenv("APISEC_S3_ACCESS_KEY", os.environ.get("APISEC_TEST_S3_ACCESS_KEY", "apisec"))
    monkeypatch.setenv("APISEC_S3_SECRET_KEY", os.environ.get("APISEC_TEST_S3_SECRET_KEY", "apisec-secret-key"))
    monkeypatch.setenv("APISEC_S3_BUCKET", "apisec-test")  # one bucket: SeaweedFS allocates volumes per bucket
    monkeypatch.setenv("APISEC_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("APISEC_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("APISEC_TOOL_LOCAL_DIR", "")
    settings_mod.reset_settings_cache()
    engine = db_session.configure()
    with engine.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")
    redis_lib.Redis.from_url(REDIS).flushdb()
    object_store.set_store(None)
    queue.set_queue(None)
    yield db_session
    engine.dispose()
    object_store.set_store(None)
    queue.set_queue(None)
    settings_mod.reset_settings_cache()


@pytest.mark.postgres
def test_migrations_match_models_and_use_native_types(stack):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from apisec.infrastructure.db.autogen import include_object
    from apisec.infrastructure.db.base import Base

    engine = stack.get_engine()
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True, "include_object": include_object})
        diff = compare_metadata(ctx, Base.metadata)
        assert diff == []  # the migration is exactly the model
        insp = inspect(conn)
        assert len(insp.get_table_names()) == 39
        cols = {c["name"]: str(c["type"]) for c in insp.get_columns("endpoints")}
        assert cols["id"] == "UUID" and cols["sources"] == "JSONB" and "TIMESTAMP" in cols["first_seen"]
        fks = {fk["referred_table"] for fk in insp.get_foreign_keys("endpoint_observations")}
        assert {"endpoints", "discovery_events", "scans"} <= fks


@pytest.mark.redis
def test_redis_queue_is_reliable_and_carries_the_kill_switch(stack):
    from apisec.infrastructure.queue import RedisQueue, get_queue

    q = get_queue()
    assert isinstance(q, RedisQueue) and q.healthy()
    q.enqueue({"type": "scan", "scan_id": "a"})
    q.enqueue({"type": "scan", "scan_id": "b"})
    assert q.depth() == 2
    job = q.dequeue(1)
    assert job["scan_id"] == "a" and q.depth() == 1
    assert RedisQueue().requeue_orphans() == 1 and q.depth() == 2  # worker died before ack: job is not lost
    seen = [q.dequeue(1), q.dequeue(1)]
    for j in seen:
        q.ack(j)
    assert {j["scan_id"] for j in seen} == {"a", "b"} and q.dequeue(0.1) is None and q.requeue_orphans() == 0
    assert not q.is_cancelled("x")
    q.signal_cancel("x")
    assert RedisQueue().is_cancelled("x")  # visible to another process/connection


@pytest.mark.s3
def test_s3_store_roundtrip_and_key_validation(stack):
    from apisec.domain.errors import NotFound, ValidationFailed
    from apisec.infrastructure.object_store import S3Store, get_store

    store = get_store()
    assert isinstance(store, S3Store) and store.healthy()
    store.put("evidence/p/s/1.json", b'{"a":1}', "application/json")
    assert store.exists("evidence/p/s/1.json") and store.get("evidence/p/s/1.json") == b'{"a":1}'
    store.delete("evidence/p/s/1.json")
    assert not store.exists("evidence/p/s/1.json")
    with pytest.raises(NotFound):
        store.get("evidence/p/s/1.json")
    with pytest.raises(ValidationFailed):
        store.put("../escape", b"x")


@pytest.mark.postgres
def test_full_scan_on_postgres_redis_and_s3(stack, lab):
    """The same scan the SQLite suite runs, through the queue, on the production back-ends."""
    from apisec.application import services as svc
    from apisec.engine.worker import process_one
    from apisec.infrastructure.db import models as m
    from tests.e2e_helpers import lab_project

    fx = ROOT / "tests/fixtures/imports"
    pid = lab_project(stack, lab)
    with stack.session_scope() as s:
        p = svc.get_project(s, pid)
        imp = svc.store_import(s, p, "openapi", (fx / "petstore-3.1.yaml").read_bytes(), "spec.yaml", lab.url)
        scan = svc.plan_scan(
            s, p, "standard", budgets={"global_rps": 300, "per_host_rps": 300}, imports=[imp], adapters={"disabled": ["crtsh"]}
        )
        svc.enqueue_scan(s, scan)
        scan_id = scan.id
    assert process_one(2.0) and not process_one(0.1)
    with stack.session_scope() as s:
        st = svc.scan_status(s, svc.get_scan(s, scan_id))
        assert st["status"] == "completed", st["error"]
        assert st["coverage"]["endpoints_validated"] >= 3 and st["coverage"]["source_contribution"]["openapi"] == 5
        ep = s.scalar(select(m.Endpoint).where(m.Endpoint.path_template == "/api/v1/health"))
        assert ep.classification == "validated" and ep.first_seen.tzinfo is not None
        # JSONB containment works on the native column type
        n = s.scalar(text("""select count(*) from endpoints where sources @> '["openapi"]'::jsonb"""))
        assert n == 5


@pytest.mark.postgres
def test_transaction_rollback_and_integrity_constraints(stack):
    from sqlalchemy.exc import IntegrityError

    from apisec.application import services as svc
    from apisec.domain.errors import Conflict
    from apisec.infrastructure.db import models as m

    with pytest.raises(RuntimeError):
        with stack.session_scope() as s:
            svc.create_project(s, "Rolled back", "rolled-back")
            raise RuntimeError("boom")
    with stack.session_scope() as s:
        assert s.scalar(select(m.Project).where(m.Project.slug == "rolled-back")) is None
        assert s.scalar(select(m.AuditEvent).where(m.AuditEvent.action == "project.create")) is None  # audit rolled back with it
        p = svc.create_project(s, "Kept", "kept")
        with pytest.raises(Conflict):
            svc.create_project(s, "Dup", "kept")
        pid = p.id
    with pytest.raises(IntegrityError):  # the database itself refuses orphans and duplicates
        with stack.session_scope() as s:
            s.add(m.Target(project_id=uuid.uuid4(), name="x", base_url="https://x.example/"))
    with pytest.raises(IntegrityError):
        with stack.session_scope() as s:
            s.add_all(
                [
                    m.ScopeRule(project_id=pid, action="include", kind="domain", pattern="a.example"),
                    m.ScopeRule(project_id=pid, action="include", kind="domain", pattern="a.example"),
                ]
            )
    with stack.session_scope() as s:  # cascade: deleting a project removes what belongs to it
        svc.add_scope_rule(s, svc.get_project(s, pid), "include", "domain", "a.example")
        s.delete(svc.get_project(s, pid))
    with stack.session_scope() as s:
        assert s.scalar(text("select count(*) from scope_rules")) == 0


@pytest.mark.postgres
def test_concurrent_writers_do_not_corrupt_or_duplicate(stack):
    """Several connections ingesting the same endpoints at once: one endpoint row, every observation kept."""
    import threading

    from apisec.application import services as svc
    from apisec.domain.enums import Classification as C
    from apisec.domain.events import DiscoveryEvent
    from apisec.domain.scope import ScopePolicy, make_rule
    from apisec.engine.pipeline import ingest_events
    from apisec.infrastructure.db import models as m

    policy = ScopePolicy(rules=(make_rule("include", "domain", "api.example.com"),))
    with stack.session_scope() as s:
        pid = svc.create_project(s, "Conc", "conc").id
    errors, done = [], []

    def writer(n: int) -> None:
        for attempt in range(6):
            try:
                with stack.session_scope() as s:
                    ingest_events(
                        s,
                        pid,
                        None,
                        policy,
                        [
                            DiscoveryEvent(
                                source=f"src{n}",
                                kind="url",
                                classification=C.OBSERVED,
                                method="GET",
                                url=f"https://api.example.com/v1/items?w={n}",
                            ),
                            DiscoveryEvent(
                                source=f"src{n}",
                                kind="url",
                                classification=C.OBSERVED,
                                method="GET",
                                url=f"https://api.example.com/v1/only-{n}",
                            ),
                        ],
                    )
                done.append(n)
                return
            except Exception as exc:  # unique-constraint race: the loser retries, as the worker's job retry does
                if attempt == 5:
                    errors.append(repr(exc))
                time.sleep(0.05 * (attempt + 1))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert errors == [] and sorted(done) == list(range(8))
    with stack.session_scope() as s:
        shared = s.scalars(select(m.Endpoint).where(m.Endpoint.path_template == "/v1/items")).all()
        assert len(shared) == 1 and shared[0].sources == [f"src{i}" for i in range(8)]
        assert s.scalar(text("select count(*) from endpoint_observations where endpoint_id = :e"), {"e": shared[0].id}) == 8
        assert s.scalar(text("select count(*) from endpoints")) == 9 and s.scalar(text("select count(*) from assets")) == 1


@pytest.mark.redis
def test_job_that_cannot_start_is_retried_then_failed_not_lost(stack, monkeypatch):
    from apisec.application import services as svc
    from apisec.engine import worker
    from apisec.infrastructure.queue import get_queue

    with stack.session_scope() as s:
        p = svc.create_project(s, "Retry", "retry")
        svc.acknowledge_authorization(s, p, "t", "Authorised for the retry test, loopback only.")
        svc.add_scope_rule(s, p, "include", "domain", "api.example.com")
        scan = svc.plan_scan(s, p, "passive")
        svc.enqueue_scan(s, scan)
        scan_id = scan.id
    calls = {"n": 0}

    def flaky(_scan_id):
        calls["n"] += 1
        raise ConnectionError("database briefly unavailable")

    monkeypatch.setattr(worker, "run_scan_now", flaky)
    monkeypatch.setattr(worker.time, "sleep", lambda _s: None)
    q = get_queue()
    while worker.process_one(0.2):
        pass
    assert calls["n"] == worker.MAX_JOB_ATTEMPTS and q.depth() == 0 and q.requeue_orphans() == 0
    with stack.session_scope() as s:
        st = svc.scan_status(s, svc.get_scan(s, scan_id))
        assert st["status"] == "failed" and "could not start" in st["error"]
        svc.resume_scan(s, svc.get_scan(s, scan_id))  # and it can be picked up again
    assert q.depth() == 1


@pytest.mark.postgres
def test_ai_workspace_and_semantic_search_on_postgres(stack):
    """JSONB vectors rank the same in process and, where the extension exists, inside pgvector."""
    from apisec.ai import analyst
    from apisec.ai import service as ai
    from apisec.application import insights
    from apisec.application import services as svc
    from apisec.infrastructure.db import models as m
    from apisec.intelligence import semantic
    from apisec.intelligence import service as research

    with stack.session_scope() as s:
        p = svc.create_project(s, "Lab", "lab")
        ids = []
        for i, vector in enumerate(([1.0, 0.0, 0.0], [0.9, 0.1, 0.0], [0.0, 1.0, 0.0])):
            k = m.VulnerabilityKnowledge(dedup_key=f"K{i}", title=f"entry {i}", cve_ids=[], ghsa_ids=[], cwe_ids=["CWE-20" if i else "CWE-200"],
                                         owasp=["API1:2023"], technologies=[], affected_versions=[], search_text=f"entry {i} cwe-20{'' if i else '0'}")  # fmt: skip
            s.add(k)
            s.flush()
            s.add(m.KnowledgeEmbedding(knowledge_id=k.id, model="p/m", dimensions=3, vector=vector))
            ids.append(k.id)
        s.flush()
        assert research.search(s, cwe="CWE-20")[0] == 2
        assert research.overview(s)["total"] == 3 and insights.owasp_matrix(s, p)["categories"][0]["research_entries"] == 3
        plain = semantic.nearest(s, "p/m", [1.0, 0.05, 0.0], 3)
        assert [k for k, _ in plain] == ids and semantic.has_pgvector(s) is False
        if s.scalar(text("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'")):
            s.execute(text("CREATE EXTENSION vector"))
            assert semantic.has_pgvector(s) is True
            ranked = semantic.nearest(s, "p/m", [1.0, 0.05, 0.0], 3)
            assert [k for k, _ in ranked] == ids and all(abs(a - b) < 1e-5 for (_, a), (_, b) in zip(plain, ranked, strict=True))
        ai.set_provider(s, "t", "local", kind="ollama", model="m")
        assert ai.providers_overview(s)[0]["last_check"] is None and ai.usage(s)["daily"] == []
        conv = m.AIConversation(project_id=p.id, created_by="a@lab.test", title="t")
        s.add(conv)
        s.flush()
        s.add(m.AIMessage(conversation_id=conv.id, position=1, role="user", content="q"))
        s.flush()
        analyst.delete_conversation(s, p, "a@lab.test", str(conv.id))
        s.flush()
        assert s.scalar(select(m.AIMessage)) is None
