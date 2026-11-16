"""Periodic housekeeping: evidence retention, orphaned jobs, scans whose worker disappeared."""

from __future__ import annotations

import logging
import signal
import time
from datetime import timedelta

from sqlalchemy import select

from apisec.config.settings import get_settings
from apisec.domain.events import utcnow
from apisec.engine.evidence import purge_expired
from apisec.infrastructure import observability as obs
from apisec.infrastructure.db import models as m
from apisec.infrastructure.db.session import session_scope
from apisec.infrastructure.object_store import get_store
from apisec.infrastructure.queue import get_queue

log = logging.getLogger("apisec.scheduler")
STALE_AFTER = timedelta(minutes=15)


def fail_stale_scans() -> int:
    """A running scan with no heartbeat lost its worker. Mark it failed so it can be resumed."""
    cutoff = utcnow() - STALE_AFTER
    with session_scope() as s:
        rows = s.scalars(select(m.Scan).where(m.Scan.status.in_(("running", "cancelling")), m.Scan.heartbeat_at < cutoff)).all()
        for scan in rows:
            cancelled = scan.cancel_requested
            scan.status = "cancelled" if cancelled else "failed"
            scan.error = "" if cancelled else "worker stopped responding; the scan can be resumed"
            scan.finished_at = utcnow()
            scan.stages = {k: ("cancelled" if v == "running" else v) for k, v in scan.stages.items()}
            s.add(
                m.AuditEvent(
                    project_id=scan.project_id,
                    actor="scheduler",
                    action=f"scan.{scan.status}",
                    resource_type="scan",
                    resource_id=str(scan.id),
                )
            )
        return len(rows)


def tick() -> dict[str, int]:
    out = {"stale_scans": fail_stale_scans(), "evidence_purged": 0, "queue_depth": 0}
    with session_scope() as s:
        out["evidence_purged"] = purge_expired(s, get_store())
    q = get_queue()
    out["queue_depth"] = q.depth()
    obs.QUEUE_DEPTH.set(out["queue_depth"])
    return out


def main() -> None:
    s = get_settings()
    obs.configure_logging(s.log_level, s.log_json)
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    log.info("scheduler started")
    while not stop["flag"]:
        try:
            log.info("tick", extra=tick())
        except Exception:  # noqa: BLE001 - keep the loop alive across transient outages
            log.exception("scheduler tick failed")
        for _ in range(60):
            if stop["flag"]:
                break
            time.sleep(1)
