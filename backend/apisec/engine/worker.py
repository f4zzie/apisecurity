"""Queue worker: takes scan jobs and runs them. `run_scan_now` is the in-process path the CLI uses."""

from __future__ import annotations

import asyncio
import logging
import signal
import time
import uuid

from apisec.config.settings import get_settings
from apisec.engine.orchestrator import LEASE, ScanBusy, ScanRunner
from apisec.infrastructure import observability as obs
from apisec.infrastructure.queue import get_queue

log = logging.getLogger("apisec.worker")
MAX_JOB_ATTEMPTS = 4


def run_scan_now(scan_id: uuid.UUID) -> str:
    from apisec.application.services import record_tool_versions

    asyncio.run(record_tool_versions(scan_id))
    return ScanRunner(scan_id).run()


def process_one(timeout: float = 1.0) -> bool:
    q = get_queue()
    job = q.dequeue(timeout)
    if job is None:
        return False
    wait = float(job.get("not_before") or 0) - time.time()
    if wait > 0:  # deferred job (see _defer_busy): put it back and do not spin
        q.enqueue(job)
        q.ack(job)
        time.sleep(min(wait, timeout, 2.0))
        return False
    try:
        if job.get("type") == "scan":
            run_scan_now(uuid.UUID(job["scan_id"]))
        else:
            log.warning("unknown job type", extra={"job_type": job.get("type")})
    except ScanBusy:
        _defer_busy(q, job)
    except Exception:  # noqa: BLE001 - a bad job must not kill the worker loop
        # The scan itself records its own failures; reaching here means the job could not even
        # start (database unavailable, scan row not visible yet). Retry a bounded number of times.
        attempt = int(job.get("attempt", 0)) + 1
        log.exception("job could not be started", extra={"attempt": attempt})
        if attempt < MAX_JOB_ATTEMPTS:
            time.sleep(min(0.2 * attempt, 2.0))
            q.enqueue({**job, "attempt": attempt})
        else:
            _mark_failed(job, "the worker could not start this scan after several attempts")
    finally:
        q.ack(job)
    return True


def _defer_busy(q: object, job: dict) -> None:
    """The scan is held by a runner with a fresh heartbeat.

    If that runner is alive its heartbeat keeps advancing and this job is a duplicate, so it is
    dropped. If the runner died (worker killed), the lease runs out and the job is retried once it
    has, so the scan resumes instead of waiting for the scheduler.
    """
    from apisec.infrastructure.db import models as m
    from apisec.infrastructure.db.session import session_scope

    with session_scope() as s:
        scan = s.get(m.Scan, uuid.UUID(str(job["scan_id"])))
        hb = scan.heartbeat_at.isoformat() if scan is not None and scan.heartbeat_at else ""
    if not hb or job.get("seen_heartbeat") not in (None, hb):
        log.info("duplicate scan job dropped: another worker is running it", extra={"scan_id": job.get("scan_id")})
        return
    log.info("scan held by another runner; retrying after its lease", extra={"scan_id": job.get("scan_id")})
    q.enqueue({**job, "seen_heartbeat": hb, "not_before": time.time() + LEASE.total_seconds() + 1})  # type: ignore[attr-defined]


def _mark_failed(job: dict, reason: str) -> None:
    from apisec.domain.events import utcnow
    from apisec.infrastructure.db import models as m
    from apisec.infrastructure.db.session import session_scope

    try:
        with session_scope() as s:
            scan = s.get(m.Scan, uuid.UUID(str(job.get("scan_id"))))
            if scan is not None and scan.status in ("queued", "running"):
                scan.status, scan.error, scan.finished_at = "failed", reason, utcnow()
    except Exception:  # noqa: BLE001
        log.exception("could not record job failure")


def main() -> None:
    s = get_settings()
    obs.configure_logging(s.log_level, s.log_json)
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    q = get_queue()
    if hasattr(q, "requeue_orphans"):
        q.requeue_orphans()
    log.info("worker started")
    while not stop["flag"]:
        obs.QUEUE_DEPTH.set(q.depth())
        process_one(2.0)
