"""Research ingestion and search: sync a source, de-duplicate, classify, store, query."""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections import Counter
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from apisec.domain.coerce import clean_text
from apisec.domain.enums import OWASP_TITLES
from apisec.domain.errors import ApisecError, NotFound, PermissionDenied, ValidationFailed
from apisec.domain.events import utcnow
from apisec.infrastructure.crypto import check_env_name
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.broker import RequestBroker
from apisec.infrastructure.net.third_party import third_party_broker
from apisec.intelligence.classify import api_relevant, owasp_categories
from apisec.intelligence.connectors.base import Connector, RawResearch
from apisec.intelligence.connectors.github_advisories import GitHubAdvisoriesConnector
from apisec.intelligence.connectors.local_export import LocalExportConnector

log = logging.getLogger("apisec.research")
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
            if k.endswith("_env") and v:
                check_env_name(str(v))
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
    key = f"{source_key}:{item.external_id}"
    # A long id is shortened with a digest: two that differ only near the end must not become one entry.
    return key if len(key) <= 200 else f"{key[:135]}-{hashlib.sha256(key.encode()).hexdigest()}"


STORE_BATCH = 200


def store_items(s: Session, source: m.IntelligenceSource, items: list[RawResearch]) -> dict[str, int]:
    counts = {"fetched": len(items), "created": 0, "updated": 0, "deduplicated": 0, "unchanged": 0}
    # In batches, not one by one: an export has thousands of reports, and SQLite lets nobody else write meanwhile.
    for start in range(0, len(items), STORE_BATCH):
        _store_batch(s, source, items[start : start + STORE_BATCH], counts)
    return counts


def _store_batch(s: Session, source: m.IntelligenceSource, items: list[RawResearch], counts: dict[str, int]) -> None:
    d, v = m.ResearchDocument, m.VulnerabilityKnowledge
    docs = {
        x.external_id: x
        for x in s.scalars(select(d).where(d.source_id == source.id, d.external_id.in_({i.external_id[:300] for i in items})))
    }
    changed: list[tuple[RawResearch, m.ResearchDocument]] = []
    for item in items:
        content_hash = hashlib.sha256((item.content_basis or item.title + item.summary).encode()).hexdigest()
        doc = docs.get(item.external_id[:300])
        if doc is not None and doc.content_hash == content_hash:
            counts["unchanged"] += 1
            continue
        if doc is None:
            doc = m.ResearchDocument(source_id=source.id, external_id=item.external_id[:300], content_hash=content_hash)
            docs[doc.external_id] = doc
            s.add(doc)
        doc.url, doc.title, doc.doc_format = item.url[:2048], item.title[:1000], item.doc_format
        doc.content_hash, doc.summary, doc.attribution, doc.license = content_hash, item.summary, item.attribution[:500], source.license
        doc.published_at, doc.source_updated_at, doc.fetched_at = item.published_at, item.updated_at, utcnow()
        changed.append((item, doc))
    s.flush()  # knowledge entries refer to the documents
    private = private_ids(s) if source.requires_authorization else set()
    known = {x.dedup_key: x for x in s.scalars(select(v).where(v.dedup_key.in_({dedup_key(i, source.key) for i, _ in changed})))}
    for item, doc in changed:
        key = dedup_key(item, source.key)
        text_blob = f"{item.title} {item.summary}"
        k = known.get(key)
        if k is None:
            k = m.VulnerabilityKnowledge(dedup_key=key, document_id=doc.id, title=item.title[:1000], state="reported",
                                         cve_ids=[], ghsa_ids=[], cwe_ids=[], owasp=[], technologies=[], affected_versions=[])  # fmt: skip
            s.add(k)
            known[key] = k
            counts["created"] += 1
        elif k.document_id == doc.id:
            counts["updated"] += 1
        else:
            counts["deduplicated"] += 1  # same vulnerability reported by another document/source
            if source.requires_authorization and k.id not in private and k.summary:
                continue  # nothing of a private report goes into an entry that is treated as public
        k.cve_ids = sorted({*k.cve_ids, *[c.upper() for c in item.cve_ids]})
        k.ghsa_ids = sorted({*k.ghsa_ids, *item.ghsa_ids})
        k.cwe_ids = sorted({*k.cwe_ids, *[c.upper() for c in item.cwe_ids]})
        k.owasp = owasp_categories(k.cwe_ids, text_blob)
        k.technologies = sorted({*k.technologies, *item.technologies})[:100]
        k.affected_versions = item.affected_versions or k.affected_versions
        k.severity = item.severity or k.severity
        if not k.summary and item.summary:
            k.summary = item.summary
            if source.requires_authorization:
                k.document_id = doc.id  # the text now comes from a private report, so `private_ids` must include it
        k.summary = k.summary or ""
        k.remediation = item.remediation or k.remediation
        k.published_at = k.published_at or item.published_at
        k.updated_at = utcnow()
        k.search_text = " ".join([k.title, k.summary, *k.cve_ids, *k.ghsa_ids, *k.cwe_ids, *k.owasp, *k.technologies]).lower()[:20000]
        have = {r.url for r in k.references}
        for url, kind in [(item.url[:2048], "source"), *[(r[:2048], "reference") for r in item.references]]:
            if url and url not in have and url.startswith(("http://", "https://")):
                k.references.append(m.ResearchReference(document_id=doc.id if kind == "source" else None,
                                                        url=url, kind=kind, title=item.title[:1000] if kind == "source" else "",
                                                        source_key=source.key))  # fmt: skip
                have.add(url)
    s.flush()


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
    s.commit()  # no write lock is held while the source answers
    own = None
    try:
        if connector.info.hosts and broker is None:
            own = broker = third_party_broker(extra_hosts=connector.info.hosts)
        if key == "local-export":  # a file has no next page: read all of it, or say that it is too long
            items = await connector.fetch(broker, dict(source.config), IMPORT_LIMIT + 1)
            _check_size(items, IMPORT_LIMIT)
        else:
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
    except Exception as exc:  # noqa: BLE001 - the run is already on record as running, so it must end in a recorded state
        s.rollback()
        if isinstance(exc, ApisecError):
            reason = exc.message
        else:
            log.exception("research sync failed")
            reason = f"the source could not be read ({type(exc).__name__})"
        run.status, run.error = "failed", reason[:1000]
        counts = {"fetched": 0, "created": 0, "updated": 0, "deduplicated": 0, "unchanged": 0}
    except BaseException:
        s.rollback()
        run.status, run.error, run.finished_at = "failed", "interrupted", utcnow()
        s.commit()
        raise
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
                 root_cause=k.root_cause, preconditions=k.preconditions, impact=k.impact, updated_at=k.updated_at,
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
    for value in (cwe, owasp):  # whole tokens: CWE-20 must not match CWE-200
        if value:
            stmt = stmt.where((" " + m.VulnerabilityKnowledge.search_text + " ").contains(f" {value.lower()} ", autoescape=True))
    if technology:
        stmt = stmt.where(m.VulnerabilityKnowledge.search_text.contains(technology.lower(), autoescape=True))
    if severity:
        wanted = severity.lower()  # sources that give no severity leave it blank
        stmt = stmt.where(m.VulnerabilityKnowledge.severity.in_(["", "unknown"] if wanted == "unknown" else [wanted]))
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


def attribution(s: Session, k: m.VulnerabilityKnowledge) -> list[dict[str, Any]]:
    """Every source document behind an entry, with its licence and when it was fetched."""
    ids = {r.document_id for r in k.references if r.document_id} | ({k.document_id} if k.document_id else set())
    d = m.ResearchDocument
    rows = s.execute(select(d, m.IntelligenceSource).join(m.IntelligenceSource, m.IntelligenceSource.id == d.source_id)
                     .where(d.id.in_(ids)).order_by(d.fetched_at)).all() if ids else []  # fmt: skip
    return [{"source": src.key, "source_name": src.name, "external_id": doc.external_id, "url": doc.url, "attribution": doc.attribution,
             "license": doc.license, "published_at": doc.published_at, "fetched_at": doc.fetched_at} for doc, src in rows]  # fmt: skip


def private_ids(s: Session) -> set[uuid.UUID]:
    """Entries that came from a source which may hold non-public reports."""
    k, d, src = m.VulnerabilityKnowledge, m.ResearchDocument, m.IntelligenceSource
    q = select(k.id).join(d, d.id == k.document_id).join(src, src.id == d.source_id).where(src.requires_authorization)
    return set(s.scalars(q))


IMPORT_LIMIT = 5000


def _check_size(items: list[RawResearch], limit: int) -> None:
    if len(items) > limit:
        raise ValidationFailed(f"the file holds more than {limit} reports; split it so that none is left out unnoticed")


def import_export(
    s: Session, data: bytes, actor: str, *, acknowledged: bool, attribution: str = "", limit: int = IMPORT_LIMIT
) -> dict[str, Any]:
    """Ingest an uploaded export through the local-export source, recorded like any sync."""
    if not acknowledged:
        raise PermissionDenied("confirm that you are authorised to hold and ingest this export")
    ensure_sources(s)
    connector = CONNECTORS["local-export"]
    assert isinstance(connector, LocalExportConnector)
    source = s.scalars(select(m.IntelligenceSource).where(m.IntelligenceSource.key == "local-export")).one()
    items = connector.parse(data, {"attribution": clean_text(attribution)} if attribution else {}, limit + 1)
    if not items:
        raise ValidationFailed("no reports found: expected a JSON list of objects that each have an id and a title")
    _check_size(items, limit)
    counts = store_items(s, source, items)
    now = utcnow()
    s.add(
        m.SourceSyncRun(
            source_id=source.id,
            status="completed",
            finished_at=now,
            **{k: counts[k] for k in ("fetched", "created", "updated", "deduplicated")},
        )
    )
    source.last_sync_at = now
    s.add(m.AuditEvent(actor=actor, action="research.import", resource_type="source", resource_id="local-export",
                       detail={**counts, "sha256": hashlib.sha256(data).hexdigest(), "authorization_confirmed": True}))  # fmt: skip
    return {"source": "local-export", "status": "completed", "error": "", **counts}


def overview(s: Session) -> dict[str, Any]:
    """Counts across the stored knowledge base, for the research page and its filters."""
    k = m.VulnerabilityKnowledge
    severity: Counter[str] = Counter()
    for name, n in s.execute(select(k.severity, func.count()).group_by(k.severity)):
        severity[name or "unknown"] += int(n)
    owasp: Counter[str] = Counter()
    cwe: Counter[str] = Counter()
    for cats, cwes in s.execute(select(k.owasp, k.cwe_ids)):
        owasp.update(cats or [])
        cwe.update(cwes or [])
    return {"total": sum(severity.values()), "severity": dict(severity), "cwe": dict(cwe.most_common(25)),
            "owasp": [{"category": str(c.value), "title": t, "count": owasp[str(c.value)]} for c, t in OWASP_TITLES.items()]}  # fmt: skip


def sync_runs(s: Session, limit: int = 20, source: str = "") -> list[dict[str, Any]]:
    q = select(m.SourceSyncRun, m.IntelligenceSource.key).join(m.IntelligenceSource, m.IntelligenceSource.id == m.SourceSyncRun.source_id)
    if source:
        q = q.where(m.IntelligenceSource.key == source)
    rows = s.execute(q.order_by(m.SourceSyncRun.created_at.desc()).limit(limit)).all()  # fmt: skip
    return [{"source": key, "status": r.status, "started_at": r.created_at, "finished_at": r.finished_at, "fetched": r.fetched,
             "created": r.created, "updated": r.updated, "deduplicated": r.deduplicated, "error": r.error} for r, key in rows]  # fmt: skip
