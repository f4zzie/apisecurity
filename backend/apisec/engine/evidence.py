"""Evidence capture: redact first, then bound, then (optionally) encrypt, then store."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from apisec.domain.events import utcnow
from apisec.domain.redaction import Redactor
from apisec.infrastructure import crypto
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.broker import BrokerResponse
from apisec.infrastructure.object_store import ObjectStore


class EvidenceRecorder:
    def __init__(
        self, session: Session, store: ObjectStore, project_id: uuid.UUID, scan_id: uuid.UUID | None,
        redactor: Redactor, *, metadata_only: bool = False, max_body_bytes: int = 65536,
        retention_days: int = 90, encrypt: bool = True,
    ) -> None:  # fmt: skip
        self.s, self.store, self.project_id, self.scan_id = session, store, project_id, scan_id
        self.redactor = redactor
        self.metadata_only = metadata_only
        self.max_body = max_body_bytes
        self.retention = retention_days
        self.encrypt = encrypt

    def exchange_document(self, resp: BrokerResponse) -> dict[str, Any]:
        """The redacted representation of one HTTP exchange. This is all that is ever persisted."""
        r = self.redactor
        doc: dict[str, Any] = {
            "request": {"method": resp.method, "url": r.url(resp.url), "headers": r.headers(resp.request_headers)},
            "response": {"status": resp.status, "headers": r.headers(resp.raw_headers), "elapsed_ms": resp.elapsed_ms,
                         "remote_ip": resp.remote_ip, "truncated": resp.truncated, "body_bytes": len(resp.body)},
            "identity": resp.auth_context,
            "redirects": resp.redirects, "blocked_redirect": resp.blocked_redirect,
        }  # fmt: skip
        if not self.metadata_only:
            req_body = resp.request_body[: self.max_body].decode("utf-8", "replace")
            doc["request"]["body"] = r.body(req_body, resp.request_headers.get("content-type", ""))
            body = resp.body[: self.max_body].decode("utf-8", "replace")
            doc["response"]["body"] = r.body(body, resp.content_type)
            doc["response"]["body_truncated_for_evidence"] = len(resp.body) > self.max_body
        return doc

    def save_exchange(self, resp: BrokerResponse, label: str, *, finding_id: uuid.UUID | None = None,
                      test_execution_id: uuid.UUID | None = None) -> m.Evidence:  # fmt: skip
        doc = self.exchange_document(resp)
        summary = {"method": resp.method, "url": doc["request"]["url"], "status": resp.status,
                   "identity": resp.auth_context, "bytes": len(resp.body)}  # fmt: skip
        return self.save_document("http_exchange", label, doc, summary, finding_id=finding_id, test_execution_id=test_execution_id)

    def save_document(self, kind: str, label: str, doc: dict[str, Any], summary: dict[str, Any] | None = None, *,
                      finding_id: uuid.UUID | None = None, test_execution_id: uuid.UUID | None = None) -> m.Evidence:  # fmt: skip
        doc = self.redactor.data(doc)
        raw = json.dumps(doc, ensure_ascii=False, sort_keys=True).encode()
        sha = hashlib.sha256(raw).hexdigest()
        ev_id = uuid.uuid4()
        key = f"evidence/{self.project_id}/{self.scan_id or 'manual'}/{ev_id}.json"
        stored = crypto.encrypt(raw).encode() if self.encrypt else raw
        self.store.put(key, stored, "application/json")
        row = m.Evidence(
            id=ev_id, project_id=self.project_id, scan_id=self.scan_id, finding_id=finding_id,
            test_execution_id=test_execution_id, kind=kind, label=label[:300], object_key=key, sha256=sha,
            size=len(raw), redacted=True, encrypted=self.encrypt, metadata_only=self.metadata_only,
            summary=self.redactor.data(summary or {}), expires_at=utcnow() + timedelta(days=self.retention),
        )  # fmt: skip
        self.s.add(row)
        self.s.flush()
        return row


def load_evidence(store: ObjectStore, row: m.Evidence) -> dict[str, Any]:
    data = store.get(row.object_key)
    if row.encrypted:
        data = crypto.decrypt(data)
    return json.loads(data)


def purge_expired(session: Session, store: ObjectStore) -> int:
    """Retention: securely delete evidence objects past their expiry; keep the tombstone row."""
    from sqlalchemy import select

    now = utcnow()
    rows = session.scalars(select(m.Evidence).where(m.Evidence.expires_at < now, m.Evidence.deleted_at.is_(None))).all()
    for row in rows:
        if row.object_key:
            store.delete(row.object_key)
        row.deleted_at, row.summary = now, {"deleted": "retention"}
    return len(rows)
