"""A scan has exactly one live runner. Crashed runners are recovered; live ones are never duplicated."""

import threading
import time
import uuid
from datetime import timedelta

import pytest

from apisec.domain.events import utcnow
from apisec.engine import orchestrator, worker
from apisec.engine.orchestrator import LEASE, Heartbeat, ScanBusy, ScanRunner, claim_scan
from apisec.infrastructure.db import models as m
from apisec.infrastructure.queue import MemoryQueue, set_queue
from tests.e2e.test_scan_flow import plan, status
from tests.e2e_helpers import lab_project
from tests.integration.test_backends import stack  # noqa: F401 - fixture


def set_scan(db, scan_id, **fields):
    with db.session_scope() as s:
        scan = s.get(m.Scan, scan_id)
        for k, v in fields.items():
            setattr(scan, k, v)


def get(db, scan_id):
    with db.session_scope() as s:
        scan = s.get(m.Scan, scan_id)
        return scan.status, scan.heartbeat_at


def test_claim_is_exclusive_and_respects_the_lease(db, lab):
    scan_id = plan(db, lab_project(db, lab), "passive")
    set_scan(db, scan_id, status="queued")
    assert claim_scan(scan_id) is True and get(db, scan_id)[0] == "running"
    assert claim_scan(scan_id) is False  # a second worker cannot take a live scan
    set_scan(db, scan_id, heartbeat_at=utcnow() - LEASE + timedelta(seconds=10))
    assert claim_scan(scan_id) is False  # still within the lease
    set_scan(db, scan_id, heartbeat_at=utcnow() - LEASE - timedelta(seconds=1))
    assert claim_scan(scan_id) is True  # the runner died: recoverable
    set_scan(db, scan_id, status="cancelling", heartbeat_at=utcnow() - LEASE * 2)
    assert claim_scan(scan_id) is True and get(db, scan_id)[0] == "cancelling"  # a cancel is not lost on recovery
    for terminal in ("completed", "cancelled"):
        set_scan(db, scan_id, status=terminal)
        assert claim_scan(scan_id) is True and get(db, scan_id)[0] == terminal  # untouched
    set_scan(db, scan_id, status="failed")
    assert claim_scan(scan_id) is True  # resume
    with pytest.raises(Exception, match="not found"):
        claim_scan(uuid.uuid4())


def test_runner_refuses_a_live_scan_and_heartbeat_keeps_it_alive(db, lab):
    scan_id = plan(db, lab_project(db, lab), "passive")
    set_scan(db, scan_id, status="running", heartbeat_at=utcnow())
    with pytest.raises(ScanBusy):
        ScanRunner(scan_id).run()
    assert lab.state["requests"] == 0
    old = utcnow() - timedelta(minutes=1)
    set_scan(db, scan_id, heartbeat_at=old)
    hb = Heartbeat(scan_id, interval=0.05)
    hb.start()
    time.sleep(0.3)
    hb.stop()
    assert get(db, scan_id)[1] > old
    set_scan(db, scan_id, status="completed", heartbeat_at=old)
    Heartbeat(scan_id).beat()
    assert get(db, scan_id)[1] == old  # never refreshes a finished scan


def test_heartbeat_runs_for_the_whole_scan(db, lab, monkeypatch):
    """A long stage must not look like a dead worker (the scheduler fails scans silent for 15 minutes)."""
    monkeypatch.setattr(orchestrator, "HEARTBEAT_INTERVAL", 0.05)
    beats = []
    real = Heartbeat.beat
    monkeypatch.setattr(Heartbeat, "beat", lambda self: (beats.append(1), real(self)))
    original = ScanRunner._run_stage

    async def slow(self, stage):
        if stage == "active_discovery":
            import asyncio

            await asyncio.sleep(0.4)
        return await original(self, stage)

    monkeypatch.setattr(ScanRunner, "_run_stage", slow)
    scan_id = plan(db, lab_project(db, lab), "standard")
    assert worker.run_scan_now(scan_id) == "completed" and len(beats) >= 4


def test_worker_drops_duplicates_and_recovers_from_a_dead_runner(db, lab, monkeypatch):
    q = MemoryQueue()
    set_queue(q)
    scan_id = plan(db, lab_project(db, lab), "passive")
    job = {"type": "scan", "scan_id": str(scan_id)}
    # 1. a live runner holds the scan and keeps beating: the duplicate is deferred once, then dropped
    set_scan(db, scan_id, status="running", heartbeat_at=utcnow())
    q.enqueue(job)
    assert worker.process_one(0.1) is True
    deferred = q.dequeue(0.1)
    assert deferred["seen_heartbeat"] and deferred["not_before"] > time.time() + LEASE.total_seconds() - 5
    set_scan(db, scan_id, heartbeat_at=utcnow() + timedelta(seconds=1))  # the live runner beat again
    q.enqueue({**deferred, "not_before": 0})
    assert worker.process_one(0.1) is True and q.depth() == 0 and get(db, scan_id)[0] == "running"
    # 2. the runner died: once its lease has expired the deferred job resumes the scan
    stale = utcnow() - LEASE - timedelta(seconds=1)
    set_scan(db, scan_id, heartbeat_at=stale)
    q.enqueue({**job, "seen_heartbeat": stale.isoformat(), "not_before": 0})
    assert worker.process_one(0.1) is True
    assert status(db, scan_id)["status"] == "completed"
    # 3. a job that is not due yet goes back on the queue without running
    q.enqueue({**job, "not_before": time.time() + 60})
    assert worker.process_one(0.05) is False and q.depth() == 1


def test_concurrent_claims_on_postgres_have_one_winner(stack):  # noqa: F811
    from apisec.application import services as svc

    with stack.session_scope() as s:
        p = svc.create_project(s, "P", "p")
        cfg = m.ScanConfig(project_id=p.id, config={}, config_hash="0" * 64)
        s.add(cfg)
        s.flush()
        scan = m.Scan(project_id=p.id, config_id=cfg.id, profile="passive", status="queued")
        s.add(scan)
        s.flush()
        scan_id = scan.id
    results, barrier = [], threading.Barrier(8)

    def go():
        barrier.wait()
        results.append(claim_scan(scan_id))

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [False] * 7 + [True]


def test_isolation_limitation_only_when_a_proxied_tool_can_run(db, lab, monkeypatch):
    """Container scans have no external tools; they must not claim tools ran without isolation."""
    from apisec.recon import base as recon_base

    monkeypatch.setattr(orchestrator, "isolation_available", lambda: False)
    monkeypatch.setenv("PATH", "/nonexistent")  # no external tool can be found
    real = recon_base.ExternalToolAdapter.availability

    scan_id = plan(db, lab_project(db, lab), "standard")
    assert worker.run_scan_now(scan_id) == "completed"
    assert not any("without network isolation" in limit for limit in status(db, scan_id)["limitations"])
    assert real is recon_base.ExternalToolAdapter.availability
