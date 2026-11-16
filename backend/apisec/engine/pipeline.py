"""Discovery events -> canonical endpoints.

Every event is stored once as an immutable DiscoveryEvent. Endpoints are derived: equivalent
observations merge into one endpoint, and each merge adds an EndpointObservation so nothing an
adapter reported is ever lost. Out-of-scope observations are kept as events and never become
endpoints.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from apisec.domain.confidence import endpoint_confidence, strongest
from apisec.domain.enums import ApiType, Classification, ParamLocation, ValidationState
from apisec.domain.events import DiscoveryEvent, classify_value, utcnow
from apisec.domain.redaction import Redactor
from apisec.domain.scope import ScopePolicy
from apisec.domain.templates import has_placeholders, infer_templates, normalize_placeholders
from apisec.domain.urls import NormalizedUrl, UrlError, normalize_url
from apisec.infrastructure.db import models as m

_LIVE = (ValidationState.LIVE.value, ValidationState.AUTH_REQUIRED.value)


def identity_key(method: str, n_origin: str, path_template: str) -> str:
    return hashlib.sha256(f"{method.upper()}\x1f{n_origin}\x1f{path_template}".encode()).hexdigest()


def event_payload(ev: DiscoveryEvent, redactor: Redactor) -> dict[str, Any]:
    return {
        "host": ev.host, "path_template": ev.path_template, "api_type": ev.api_type.value,
        "parameters": [{"name": p.name, "in": p.location.value, "required": p.required, "type": p.schema_type,
                        "value_class": p.example_class} for p in ev.parameters],
        "request_content_types": ev.request_content_types, "response_content_types": ev.response_content_types,
        "auth": ev.auth, "status_code": ev.status_code, "deprecated": ev.deprecated, "spec_ref": ev.spec_ref,
        "raw": redactor.data(ev.raw),
    }  # fmt: skip


@dataclass
class _Candidate:
    event_id: uuid.UUID
    ev: DiscoveryEvent
    n: NormalizedUrl
    method: str
    method_assumed: bool
    declared_template: str | None


@dataclass
class IngestStats:
    events: int = 0
    out_of_scope: int = 0
    invalid: int = 0
    endpoints_created: int = 0
    endpoints_updated: int = 0
    endpoints_merged: int = 0
    assets: int = 0
    external_findings: list[tuple[uuid.UUID, DiscoveryEvent]] = field(default_factory=list)


class EndpointIngestor:
    def __init__(self, session: Session, project_id: uuid.UUID, scan_id: uuid.UUID | None, policy: ScopePolicy) -> None:
        self.s = session
        self.project_id = project_id
        self.scan_id = scan_id
        self.policy = policy
        self.redactor = Redactor(pii=())
        self.stats = IngestStats()
        self._pending: list[_Candidate] = []
        self._seen_hashes: set[str] = set()

    # ---- stage 1: record the raw event ------------------------------------------------
    def record(self, ev: DiscoveryEvent, adapter_execution_id: uuid.UUID | None = None) -> uuid.UUID | None:
        url = self.redactor.url(ev.url) if ev.url else None
        payload = event_payload(ev, self.redactor)
        n: NormalizedUrl | None = None
        in_scope = None
        if ev.url and ev.kind in ("url", "endpoint", "parameter"):
            try:
                n = normalize_url(ev.url)
                decision = self.policy.evaluate_url(n)
                in_scope = decision.allowed
                payload["scope"] = decision.reason
            except UrlError as exc:
                payload["invalid_url"] = str(exc)[:200]
                self.stats.invalid += 1
        content_hash = hashlib.sha256(
            json.dumps([ev.source, ev.kind, ev.classification.value, url, ev.method, payload], sort_keys=True, default=str).encode()
        ).hexdigest()
        if content_hash in self._seen_hashes:
            return None  # identical event already recorded in this ingest (tools repeat themselves)
        self._seen_hashes.add(content_hash)
        row = m.DiscoveryEvent(
            project_id=self.project_id, scan_id=self.scan_id, adapter_execution_id=adapter_execution_id,
            source=ev.source, kind=ev.kind, classification=ev.classification.value, url=url[:8192] if url else None,
            method=ev.method, payload=payload, content_hash=content_hash, observed_at=ev.observed_at,
            source_timestamp=ev.source_timestamp,
        )  # fmt: skip
        self.s.add(row)
        self.s.flush()
        self.stats.events += 1
        if ev.kind == "host" and ev.host:
            self._asset_from_host(ev)
        elif ev.kind == "service" and ev.host:
            self._service(ev)
        elif ev.kind in ("external_finding", "secret_indicator"):
            self.stats.external_findings.append((row.id, ev))
        elif n is not None:
            if in_scope:
                method = (ev.method or "GET").upper()
                self._pending.append(_Candidate(row.id, ev, n, method, ev.method is None, ev.path_template))
            else:
                self.stats.out_of_scope += 1
        return row.id

    # ---- assets -----------------------------------------------------------------------
    def _asset(self, host: str, port: int, scheme: str, source: str, **meta: Any) -> m.Asset:
        row = self.s.scalar(select(m.Asset).where(
            m.Asset.project_id == self.project_id, m.Asset.host == host, m.Asset.port == port, m.Asset.scheme == scheme))  # fmt: skip
        if row is None:
            row = m.Asset(project_id=self.project_id, host=host, port=port, scheme=scheme, sources=[], ips=[], meta={})
            self.s.add(row)
            self.stats.assets += 1
        row.sources = sorted({*row.sources, source})
        row.last_seen = utcnow()
        if meta:
            row.meta = {**row.meta, **{k: v for k, v in meta.items() if v not in (None, "", [])}}
        self.s.flush()
        return row

    def _asset_from_host(self, ev: DiscoveryEvent) -> None:
        assert ev.host
        decision = self.policy.evaluate_host(ev.host, 443)
        asset = self._asset(ev.host, 443, "https", ev.source, resolves=ev.raw.get("resolves"))
        asset.in_scope = decision.allowed
        ips = ev.raw.get("ips")
        if isinstance(ips, list):
            asset.ips = sorted({*asset.ips, *[str(i) for i in ips]})

    def _service(self, ev: DiscoveryEvent) -> None:
        port = int(ev.raw.get("port", 0))
        if not 0 < port < 65536:
            return
        scheme = "https" if port in (443, 8443) else "http"
        asset = self._asset(str(ev.host), port, scheme, ev.source, service=ev.raw.get("service"), port_open=True)
        asset.in_scope = self.policy.evaluate_host(str(ev.host), port).allowed

    # ---- stage 2: derive endpoints ----------------------------------------------------
    def finalize(self) -> IngestStats:
        if not self._pending:
            return self.stats
        by_origin: dict[str, list[_Candidate]] = {}
        for c in self._pending:
            by_origin.setdefault(c.n.origin, []).append(c)
        for origin, cands in by_origin.items():
            self._finalize_origin(origin, cands)
        self._pending.clear()
        self.s.flush()
        return self.stats

    def _finalize_origin(self, origin: str, cands: list[_Candidate]) -> None:
        first = cands[0].n
        asset = self._asset(first.host, first.port, first.scheme, cands[0].ev.source)
        asset.in_scope = True
        existing = list(self.s.scalars(select(m.Endpoint).where(
            m.Endpoint.project_id == self.project_id, m.Endpoint.scheme == first.scheme,
            m.Endpoint.host == first.host, m.Endpoint.port == first.port)))  # fmt: skip
        known_templates = {e.path_template for e in existing if has_placeholders(e.path_template)}
        # Specs, collections and router sources carry placeholders in the URL itself
        # (/users/{id}, /users/:id). The path was percent-normalised, so braces arrive encoded.
        for c in cands:
            decoded = normalize_placeholders(c.n.path.replace("%7B", "{").replace("%7D", "}"))
            c.declared_template = decoded if has_placeholders(decoded) else None
            if c.declared_template:
                known_templates.add(c.declared_template)
        literal_existing = {e.path_template for e in existing if not has_placeholders(e.path_template)}
        concrete = [c.n.path for c in cands if not c.declared_template]
        inferred = infer_templates([*concrete, *literal_existing], sorted(known_templates))
        by_key = {e.identity_key: e for e in existing}
        for c in cands:
            if c.declared_template:
                template, evidence = c.declared_template, "spec" if c.ev.kind == "endpoint" else "declared_placeholder"
            else:
                r = inferred[c.n.path]
                template, evidence = r.template, r.evidence
            self._upsert(c, origin, template, evidence, asset, by_key)
        # earlier literal endpoints that now have a template: fold them in, keeping observations
        for e in existing:
            if has_placeholders(e.path_template):
                continue
            folded = inferred.get(e.path_template)
            if folded and folded.template != e.path_template:
                key = identity_key(e.method, origin, folded.template)
                target = by_key.get(key)
                if target is None:
                    by_key.pop(e.identity_key, None)
                    e.identity_key, e.path_template, e.template_evidence = key, folded.template, folded.evidence
                    by_key[key] = e
                elif target.id != e.id:
                    self._merge(e, target)
                    by_key.pop(e.identity_key, None)

    def _upsert(self, c: _Candidate, origin: str, template: str, evidence: str, asset: m.Asset, by_key: dict[str, m.Endpoint]) -> None:
        ev = c.ev
        key = identity_key(c.method, origin, template)
        ep = by_key.get(key)
        now = utcnow()
        if ep is None:
            ep = m.Endpoint(
                project_id=self.project_id, asset_id=asset.id, identity_key=key, method=c.method, scheme=c.n.scheme,
                host=c.n.host, port=c.n.port, canonical_url=origin + template, original_url=self.redactor.url(ev.url or "")[:8192],
                path_template=template, template_evidence=evidence, example_path="" if c.declared_template else c.n.path,
                api_type=ev.api_type.value, classification=ev.classification.value, source_classification=ev.classification.value,
                method_assumed=c.method_assumed, sources=[], request_content_types=[], response_content_types=[],
                auth_requirements=[], confidence_factors=[], response_fingerprints={}, first_seen=now, last_seen=now,
            )  # fmt: skip
            self.s.add(ep)
            self.s.flush()
            by_key[key] = ep
            self.stats.endpoints_created += 1
        else:
            self.stats.endpoints_updated += 1
            if ep.method_assumed and not c.method_assumed:
                ep.method_assumed = False
            if evidence == "spec" and ep.template_evidence != "spec":
                ep.template_evidence = "spec"
            if not ep.example_path and not c.declared_template:
                ep.example_path = c.n.path
        ep.last_seen = now
        ep.sources = sorted({*ep.sources, ev.source})
        ep.request_content_types = sorted({*ep.request_content_types, *[t for t in ev.request_content_types if t]})
        ep.response_content_types = sorted({*ep.response_content_types, *[t for t in ev.response_content_types if t]})
        ep.auth_requirements = sorted({*ep.auth_requirements, *ev.auth})
        ep.deprecated = ep.deprecated or ev.deprecated
        if ev.spec_ref and not ep.spec_ref:
            ep.spec_ref = ev.spec_ref[:500]
        if ev.api_type is not ApiType.UNKNOWN and ep.api_type == ApiType.UNKNOWN.value:
            ep.api_type = ev.api_type.value
        self.s.add(m.EndpointObservation(
            endpoint_id=ep.id, scan_id=self.scan_id, discovery_event_id=c.event_id, source=ev.source,
            classification=ev.classification.value, original_url=self.redactor.url(ev.url or "")[:8192],
            query=self.redactor.url("http://x/?" + c.n.query).partition("?")[2][:8192] if c.n.query else "",
            status_code=ev.status_code, observed_at=ev.observed_at, source_timestamp=ev.source_timestamp,
        ))  # fmt: skip
        params = {(p.name, p.location): p for p in ep.parameters}

        def add_param(name: str, loc: ParamLocation, required: bool, stype: str | None, vclass: str | None) -> None:
            if not name or len(name) > 500:
                return
            row = params.get((name, loc.value))
            if row is None:
                row = m.Parameter(endpoint_id=ep.id, name=name, location=loc.value, value_classes=[], sources=[])
                ep.parameters.append(row)
                params[(name, loc.value)] = row
            row.required = row.required or required
            row.schema_type = row.schema_type or stype
            row.sources = sorted({*row.sources, ev.source})
            if vclass:
                row.value_classes = sorted({*row.value_classes, vclass})

        for k, v in c.n.query_params:  # query parameters are never dropped: classified and kept
            add_param(k, ParamLocation.QUERY, False, None, classify_value(v))
        for p in ev.parameters:
            add_param(p.name, p.location, p.required, p.schema_type, p.example_class)
        for seg in template.split("/"):
            if seg.startswith("{") and seg.endswith("}"):
                add_param(seg[1:-1], ParamLocation.PATH, True, None, None)
        if ev.request_schema:
            self._schema(m.RequestSchema, ep.id, ev.source, (ev.request_content_types or ["application/json"])[0], ev.request_schema)
        for status, rs in (ev.response_schemas or {}).items():
            self._schema(m.ResponseSchema, ep.id, ev.source, rs.get("content_type", "application/json"), rs.get("schema") or {}, status)
        self._rescore(ep)

    def _schema(
        self, model: Any, endpoint_id: uuid.UUID, source: str, ctype: str, schema: dict[str, Any], status: str | None = None
    ) -> None:
        q = select(model).where(model.endpoint_id == endpoint_id, model.source == source, model.content_type == ctype)
        if status is not None:
            q = q.where(model.status_code == str(status))
        row = self.s.scalar(q)
        if row is None:
            kwargs = {"endpoint_id": endpoint_id, "source": source, "content_type": ctype[:200], "schema": schema}
            if status is not None:
                kwargs["status_code"] = str(status)[:10]
            self.s.add(model(**kwargs))
        else:
            row.schema = schema

    def _rescore(self, ep: m.Endpoint) -> None:
        self.s.flush()
        rescore_endpoint(self.s, ep)

    def _merge(self, old: m.Endpoint, target: m.Endpoint) -> None:
        """Fold `old` into `target` without discarding any observation."""
        self.s.flush()
        self.s.execute(update(m.EndpointObservation).where(m.EndpointObservation.endpoint_id == old.id).values(endpoint_id=target.id))
        for table in (m.Finding, m.TestExecution):
            self.s.execute(update(table).where(table.endpoint_id == old.id).values(endpoint_id=target.id))
        have = {(p.name, p.location) for p in target.parameters}
        for p in list(old.parameters):
            if (p.name, p.location) not in have:
                target.parameters.append(m.Parameter(endpoint_id=target.id, name=p.name, location=p.location, required=p.required,
                                                     schema_type=p.schema_type, value_classes=p.value_classes, sources=p.sources))  # fmt: skip
        target.sources = sorted({*target.sources, *old.sources})
        target.first_seen = min(target.first_seen, old.first_seen)
        if not target.example_path:
            target.example_path = old.example_path
        if old.validation_state in _LIVE and target.validation_state not in _LIVE:
            target.validation_state, target.response_fingerprints = old.validation_state, old.response_fingerprints
        self.s.delete(old)
        self.s.flush()
        self.stats.endpoints_merged += 1
        rescore_endpoint(self.s, target)


def rescore_endpoint(session: Session, ep: m.Endpoint) -> None:
    """Recompute classification and confidence from the endpoint's observations."""
    rows = session.execute(
        select(m.EndpointObservation.classification, m.EndpointObservation.source).where(m.EndpointObservation.endpoint_id == ep.id)
    ).all()
    classes = [Classification(c) for c, _ in rows if c != Classification.VALIDATED.value] or [
        Classification(ep.source_classification or ep.classification)
    ]
    sources = {s for c, s in rows if c != Classification.VALIDATED.value and s != "apisec-validator"}
    source_cls = strongest(classes)
    state = ValidationState(ep.validation_state)
    ep.source_classification = source_cls.value
    ep.classification = Classification.VALIDATED.value if state.value in _LIVE else source_cls.value
    result = endpoint_confidence(classes, max(len(sources), 1), state)
    ep.confidence, ep.confidence_factors = result.score, result.factors


def ingest_events(session: Session, project_id: uuid.UUID, scan_id: uuid.UUID | None, policy: ScopePolicy,
                  events: list[DiscoveryEvent], adapter_execution_id: uuid.UUID | None = None) -> IngestStats:  # fmt: skip
    ing = EndpointIngestor(session, project_id, scan_id, policy)
    for ev in events:
        ing.record(ev, adapter_execution_id)
    return ing.finalize()
