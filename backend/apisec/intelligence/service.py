"""Research ingestion and search: sync a source, de-duplicate, classify, store, query."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from apisec.domain.errors import ApisecError, NotFound, PermissionDenied, ValidationFailed
from apisec.domain.events import utcnow
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.broker import RequestBroker
from apisec.infrastructure.net.third_party import third_party_broker
from apisec.intelligence.classify import api_relevant, owasp_categories
from apisec.intelligence.connectors.base import Connector, RawResearch
from apisec.intelligence.connectors.github_advisories import GitHubAdvisoriesConnector
from apisec.intelligence.connectors.local_export import LocalExportConnector

CONNECTORS: dict[str, Connector] = {c.info.key: c for c in (GitHubAdvisoriesConnector(), LocalExportConnector())}
# Sources named in the product brief that have no connector here, with the reason.
NOT_IMPLEMENTED_SOURCES = {
    "hackerone-hacktivity": "no connector: use an authorised export with local-export",
    "bugcrowd-crowdstream": "no connector: use an authorised export with local-export",
    "github-releases": "no connector yet",
    "owasp-resources": "no connector yet",
}


def ensure_sources(s: Session) -> list[m.IntelligenceSource]:
    rows = {r.key: r for r in s.scalars(select(m.IntelligenceSource))}
    for key, conn in CONNECTORS.items():
        if key not in rows:
            i = conn.info
            row = m.IntelligenceSource(key=key, name=i.name, kind=i.kind, url=i.url, license=i.license, terms_note=i.terms_note,
                                       requires_authorization=i.requires_authorization, enabled=not i.requires_authorization)  # fmt: skip
            s.add(row)
            rows[key] = row
    s.flush()
    return sorted(rows.values(), key=lambda r: r.key)


def source_dict(r: m.IntelligenceSource) -> dict[str, Any]:
    return {"key": r.key, "name": r.name, "kind": r.kind, "url": r.url, "license": r.license, "terms_note": r.terms_note,
            "requires_authorization": r.requires_authorization, "authorization_acknowledged": r.authorization_acknowledged,
            "enabled": r.enabled, "last_sync_at": r.last_sync_at, "config": {k: v for k, v in r.config.items() if "token" not in k.lower() or k.endswith("_env")}}  # fmt: skip


def configure_source(s: Session, key: str, actor: str, *, enabled: bool | None = None, acknowledge: bool = False,
                     config: dict[str, Any] | None = None) -> m.IntelligenceSource:  # fmt: skip
    ensure_sources(s)
    row = s.scalar(select(m.IntelligenceSource).where(m.IntelligenceSource.key == key))
    if row is None:
        raise NotFound(f"unknown research source {key!r}")
    if config is not None:
        for k, v in config.items():
            if "token" in k.lower() and not k.endswith("_env"):
                raise ValidationFailed("credentials are referenced by environment variable name (token_env), never stored")
            if not isinstance(v, (str, int, bool)):
                raise ValidationFailed("source configuration values must be strings, numbers or booleans")
        row.config = dict(config)
    if acknowledge:
        row.authorization_acknowledged = True
    if enabled is not None:
        row.enabled = enabled
    s.add(m.AuditEvent(actor=actor, action="research.source_configure", resource_type="source", resource_id=key,
                       detail={"enabled": row.enabled, "acknowledged": row.authorization_acknowledged}))  # fmt: skip
    return row


def dedup_key(item: RawResearch, source_key: str) -> str:
    """One knowledge entry per vulnerability: CVE first, then GHSA, then the source's own id."""
    if item.cve_ids:
        return sorted(item.cve_ids)[0].upper()
    if item.ghsa_ids:
        return sorted(item.ghsa_ids)[0]
    return f"{source_key}:{item.external_id}"[:200]


def store_items(s: Session, source: m.IntelligenceSource, items: list[RawResearch]) -> dict[str, int]:
    counts = {"fetched": len(items), "created": 0, "updated": 0, "deduplicated": 0, "unchanged": 0}
    for item in items:
        content_hash = hashlib.sha256((item.content_basis or item.title + item.summary).encode()).hexdigest()
        doc = s.scalar(
            select(m.ResearchDocument).where(m.ResearchDocument.source_id == source.id, m.ResearchDocument.external_id == item.external_id)
        )
        if doc is not None and doc.content_hash == content_hash:
            counts["unchanged"] += 1
            continue
        if doc is None:
            doc = m.ResearchDocument(source_id=source.id, external_id=item.external_id[:300], content_hash=content_hash)
            s.add(doc)
        doc.url, doc.title, doc.doc_format = item.url[:2048], item.title[:1000], item.doc_format
        doc.content_hash, doc.summary, doc.attribution, doc.license = content_hash, item.summary, item.attribution[:500], source.license
        doc.published_at, doc.source_updated_at, doc.fetched_at = item.published_at, item.updated_at, utcnow()
        s.flush()
        key = dedup_key(item, source.key)
        text_blob = f"{item.title} {item.summary}"
        k = s.scalar(select(m.VulnerabilityKnowledge).where(m.VulnerabilityKnowledge.dedup_key == key))
        if k is None:
            k = m.VulnerabilityKnowledge(dedup_key=key, document_id=doc.id, title=item.title[:1000], state="reported",
                                         cve_ids=[], ghsa_ids=[], cwe_ids=[], owasp=[], technologies=[], affected_versions=[])  # fmt: skip
            s.add(k)
            counts["created"] += 1
        elif k.document_id == doc.id:
            counts["updated"] += 1
        else:
            counts["deduplicated"] += 1  # same vulnerability reported by another document/source
        k.cve_ids = sorted({*k.cve_ids, *[c.upper() for c in item.cve_ids]})
        k.ghsa_ids = sorted({*k.ghsa_ids, *item.ghsa_ids})
        k.cwe_ids = sorted({*k.cwe_ids, *[c.upper() for c in item.cwe_ids]})
        k.owasp = owasp_categories(k.cwe_ids, text_blob)
        k.technologies = sorted({*k.technologies, *item.technologies})[:100]
        k.affected_versions = item.affected_versions or k.affected_versions
        k.severity = item.severity or k.severity
        k.summary = k.summary or item.summary
        k.remediation = item.remediation or k.remediation
        k.published_at = k.published_at or item.published_at
        k.updated_at = utcnow()
        k.search_text = " ".join([k.title, k.summary, *k.cve_ids, *k.ghsa_ids, *k.cwe_ids, *k.owasp, *k.technologies]).lower()[:20000]
        s.flush()
        have = {r.url for r in k.references}
        for url, kind in [(item.url, "source"), *[(r, "reference") for r in item.references]]:
            if url and url not in have and url.startswith(("http://", "https://")):
                k.references.append(m.ResearchReference(knowledge_id=k.id, document_id=doc.id if kind == "source" else None,
                                                        url=url[:2048], kind=kind, title=item.title[:1000] if kind == "source" else "",
                                                        source_key=source.key))  # fmt: skip
                have.add(url)
    return counts


async def sync_source(s: Session, key: str, actor: str, limit: int = 50, broker: RequestBroker | None = None) -> dict[str, Any]:
    """Run one connector and record the run. Fails closed on unacknowledged private sources."""
    ensure_sources(s)
    source = s.scalar(select(m.IntelligenceSource).where(m.IntelligenceSource.key == key))
    if source is None or key not in CONNECTORS:
        raise NotFound(f"unknown research source {key!r}")
    if source.requires_authorization and not source.authorization_acknowledged:
        raise PermissionDenied(f"source {key} may contain non-public reports; acknowledge your authorisation to ingest it first")
    if not source.enabled:
        raise ValidationFailed(f"source {key} is disabled")
    connector = CONNECTORS[key]
    run = m.SourceSyncRun(source_id=source.id, status="running")
    s.add(run)
    s.flush()
    own = None
    try:
        if connector.info.hosts and broker is None:
            own = broker = third_party_broker(extra_hosts=connector.info.hosts)
        items = await connector.fetch(broker, dict(source.config), min(max(limit, 1), 100))
        counts = store_items(s, source, items)
        run.status, run.fetched, run.created, run.updated, run.deduplicated = (
            "completed",
            counts["fetched"],
            counts["created"],
            counts["updated"],
            counts["deduplicated"],
        )
        source.last_sync_at = utcnow()
    except ApisecError as exc:
        run.status, run.error = "failed", exc.message[:1000]
        counts = {"fetched": 0, "created": 0, "updated": 0, "deduplicated": 0, "unchanged": 0}
    finally:
        if own is not None:
            await own.aclose()
    run.finished_at = utcnow()
    s.add(
        m.AuditEvent(actor=actor, action="research.sync", resource_type="source", resource_id=key, detail={"status": run.status, **counts})
    )
    return {"source": key, "status": run.status, "error": run.error, **counts}


def knowledge_dict(k: m.VulnerabilityKnowledge, full: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {"id": str(k.id), "key": k.dedup_key, "title": k.title, "severity": k.severity, "cve_ids": k.cve_ids, "ghsa_ids": k.ghsa_ids,
         "cwe_ids": k.cwe_ids, "owasp": k.owasp, "technologies": k.technologies[:10], "state": k.state,
         "published_at": k.published_at, "api_relevant": api_relevant(k.cwe_ids, k.search_text)}  # fmt: skip
    if full:
        d.update(summary=k.summary, remediation=k.remediation, affected_versions=k.affected_versions, technologies=k.technologies,
                 references=[{"url": r.url, "kind": r.kind, "source": r.source_key} for r in k.references],
                 executable=False, note="Reference material only. Nothing here is executed or converted into a test.")  # fmt: skip
    return d


def search(s: Session, q: str = "", *, cwe: str = "", owasp: str = "", severity: str = "", technology: str = "",
           limit: int = 50, offset: int = 0) -> tuple[int, list[m.VulnerabilityKnowledge]]:  # fmt: skip
    stmt = select(m.VulnerabilityKnowledge)
    terms = [t for t in q.lower().split() if t][:8]
    if terms:
        if s.bind is not None and s.bind.dialect.name == "postgresql":
            stmt = stmt.where(text("to_tsvector('simple', search_text) @@ plainto_tsquery('simple', :q)").bindparams(q=" ".join(terms)))
        else:
            for t in terms:
                stmt = stmt.where(m.VulnerabilityKnowledge.search_text.contains(t))
    for value in (cwe.upper(), owasp, technology.lower()):
        if value:
            stmt = stmt.where(m.VulnerabilityKnowledge.search_text.contains(value.lower()))
    if severity:
        stmt = stmt.where(m.VulnerabilityKnowledge.severity == severity.lower())
    total = int(s.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = s.scalars(stmt.order_by(m.VulnerabilityKnowledge.published_at.desc().nulls_last(), m.VulnerabilityKnowledge.title)
                     .limit(min(limit, 200)).offset(offset)).all()  # fmt: skip
    return total, list(rows)


def get_knowledge(s: Session, knowledge_id: str) -> m.VulnerabilityKnowledge:
    try:
        row = s.get(m.VulnerabilityKnowledge, uuid.UUID(knowledge_id))
    except ValueError:
        row = None
    if row is None:
        raise NotFound("research entry not found")
    return row


def sync_runs(s: Session, limit: int = 20) -> list[dict[str, Any]]:
    rows = s.execute(select(m.SourceSyncRun, m.IntelligenceSource.key).join(m.IntelligenceSource, m.IntelligenceSource.id == m.SourceSyncRun.source_id)
                     .order_by(m.SourceSyncRun.created_at.desc()).limit(limit)).all()  # fmt: skip
    return [{"source": key, "status": r.status, "started_at": r.created_at, "finished_at": r.finished_at, "fetched": r.fetched,
             "created": r.created, "updated": r.updated, "deduplicated": r.deduplicated, "error": r.error} for r, key in rows]  # fmt: skip
