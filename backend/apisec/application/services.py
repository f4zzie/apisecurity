"""Use cases shared by the CLI, the REST API and the dashboard. No transport concerns here."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from sqlalchemy import String, cast, func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from apisec import __version__
from apisec.config.profiles import get_profile
from apisec.config.schema import ApisecConfig
from apisec.domain.enums import ScanStatus
from apisec.domain.errors import AuthorizationNotAcknowledged, Conflict, NotFound, ValidationFailed
from apisec.domain.events import utcnow
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure import crypto
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.limits import Limits
from apisec.infrastructure.object_store import get_store
from apisec.infrastructure.queue import get_queue
from apisec.recon.importers import IMPORT_KINDS, import_document
from apisec.testing.status import SECURITY_TESTING_LIMITATION, security_testing_status

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,98}$")


def audit(s: Session, actor: str, action: str, project_id: uuid.UUID | None = None, resource_type: str = "",
          resource_id: str | uuid.UUID = "", **detail: Any) -> None:  # fmt: skip
    s.add(m.AuditEvent(project_id=project_id, actor=actor or "system", action=action, resource_type=resource_type,
                       resource_id=str(resource_id), detail=detail))  # fmt: skip


# ---- projects, targets, scope ------------------------------------------------------------
def create_project(s: Session, name: str, slug: str, actor: str = "cli", description: str = "") -> m.Project:
    if not _SLUG.match(slug):
        raise ValidationFailed("slug must be lower-case letters, digits and dashes")
    if s.scalar(select(m.Project).where(m.Project.slug == slug)):
        raise Conflict(f"project {slug!r} already exists")
    p = m.Project(name=name, slug=slug, description=description)
    s.add(p)
    s.flush()
    audit(s, actor, "project.create", p.id, "project", p.id)
    return p


def get_project(s: Session, ref: str | uuid.UUID) -> m.Project:
    p = None
    if isinstance(ref, uuid.UUID):
        p = s.get(m.Project, ref)
    else:
        p = s.scalar(select(m.Project).where(m.Project.slug == ref))
        if p is None:
            try:
                p = s.get(m.Project, uuid.UUID(ref))
            except ValueError:
                p = None
    if p is None:
        raise NotFound(f"project {ref!r} not found")
    return p


def acknowledge_authorization(s: Session, project: m.Project, actor: str, statement: str) -> None:
    if len(statement.strip()) < 20:
        raise ValidationFailed("describe the authorisation (who granted it, for what, until when) in at least 20 characters")
    project.authorization_acknowledged = True
    project.authorization_statement = statement.strip()
    project.authorization_acknowledged_by = actor
    project.authorization_acknowledged_at = utcnow()
    audit(s, actor, "project.authorization_acknowledged", project.id, "project", project.id, statement=statement[:500])


def add_scope_rule(s: Session, project: m.Project, action: str, kind: str, pattern: str, ports: list[int] | None = None,
                   any_port: bool = False, actor: str = "cli", note: str = "") -> m.ScopeRule:  # fmt: skip
    rule = make_rule(action, kind, pattern, ports or [], any_port)
    exists = s.scalar(select(m.ScopeRule).where(m.ScopeRule.project_id == project.id, m.ScopeRule.action == rule.action.value,
                                                m.ScopeRule.kind == rule.kind.value, m.ScopeRule.pattern == rule.pattern))  # fmt: skip
    if exists:
        raise Conflict("that scope rule already exists")
    row = m.ScopeRule(project_id=project.id, action=rule.action.value, kind=rule.kind.value, pattern=rule.pattern,
                      ports=list(rule.ports), any_port=rule.any_port, note=note)  # fmt: skip
    s.add(row)
    s.flush()
    audit(s, actor, "scope.rule_add", project.id, "scope_rule", row.id, rule=rule.to_dict())
    return row


def project_policy(s: Session, project: m.Project) -> ScopePolicy:
    rules = s.scalars(select(m.ScopeRule).where(m.ScopeRule.project_id == project.id).order_by(m.ScopeRule.created_at)).all()
    return ScopePolicy(
        rules=tuple(make_rule(r.action, r.kind, r.pattern, r.ports, r.any_port, str(r.id)) for r in rules),
        allow_private_cidrs=tuple(project.allow_private_cidrs),
    )


def add_target(s: Session, project: m.Project, name: str, base_url: str, actor: str = "cli") -> m.Target:
    from apisec.domain.urls import UrlError, normalize_url

    try:
        n = normalize_url(base_url)
    except UrlError as exc:
        raise ValidationFailed(f"invalid target URL: {exc}") from exc
    if s.scalar(select(m.Target).where(m.Target.project_id == project.id, m.Target.base_url == n.canonical)):
        raise Conflict("target already registered")
    t = m.Target(project_id=project.id, name=name, base_url=n.canonical)
    s.add(t)
    s.flush()
    audit(s, actor, "target.add", project.id, "target", t.id, base_url=n.canonical)
    return t


def scope_preview(s: Session, project: m.Project, extra_urls: list[str] | None = None) -> dict[str, Any]:
    """What a scan would be allowed to touch, before anything is sent."""
    policy = project_policy(s, project)
    targets = s.scalars(select(m.Target).where(m.Target.project_id == project.id)).all()
    rows = []
    for url in [*[t.base_url for t in targets], *(extra_urls or [])]:
        d = policy.evaluate_url(url)
        rows.append({"url": url, **d.to_dict()})
    return {
        "authorization_acknowledged": project.authorization_acknowledged,
        "include": [r.to_dict() for r in policy.includes],
        "exclude": [r.to_dict() for r in policy.excludes],
        "allow_private_cidrs": list(policy.allow_private_cidrs),
        "default_ports": list(policy.default_ports),
        "always_blocked": "loopback, private, link-local, CGNAT, multicast, reserved and cloud-metadata addresses",
        "targets": rows,
        "ready": project.authorization_acknowledged
        and bool(policy.includes)
        and all(r["allowed"] for r in rows[: len(targets)])
        and bool(targets),
    }


def check_project_env(s: Session, name: str) -> None:
    """A project's credential goes to that project's targets, so it may not be one the installation uses for itself."""
    from apisec.ai.service import installation_env

    if name in installation_env(s):
        raise ValidationFailed(f"{name} holds a credential of this installation; use a separate variable for the project's test identity")


def add_auth_context(s: Session, project: m.Project, name: str, secret_ref: str = "", secret_value: str = "", *,
                     role: str = "user", kind: str = "bearer", header_name: str = "Authorization", privileged: bool = False,
                     owned_objects: dict[str, list[str]] | None = None, actor: str = "cli") -> m.AuthContext:  # fmt: skip
    if not re.match(r"^[a-z][a-z0-9_]{0,63}$", name):
        raise ValidationFailed("auth context names look like user_a, user_b, admin_test")
    if s.scalar(select(m.AuthContext).where(m.AuthContext.project_id == project.id, m.AuthContext.name == name)):
        raise Conflict(f"auth context {name!r} already exists")
    if secret_value:
        ref, enc = "stored", crypto.encrypt(secret_value)
    elif re.match(r"^env:[A-Za-z_][A-Za-z0-9_]*$", secret_ref):
        crypto.check_env_name(secret_ref[4:])
        check_project_env(s, secret_ref[4:])
        ref, enc = secret_ref, ""
    else:
        raise ValidationFailed("provide secret_ref as env:VARIABLE or a secret value to store encrypted")
    row = m.AuthContext(project_id=project.id, name=name, role=role, kind=kind, header_name=header_name, secret_ref=ref,
                        encrypted_secret=enc, privileged=privileged, owned_objects=owned_objects or {})  # fmt: skip
    s.add(row)
    s.flush()
    audit(s, actor, "auth_context.add", project.id, "auth_context", row.id, name=name, secret_ref=ref)
    return row


def apply_config(s: Session, cfg: ApisecConfig, actor: str = "cli") -> m.Project:
    """Create or update a project from a validated configuration file (idempotent)."""
    project = s.scalar(select(m.Project).where(m.Project.slug == cfg.project.slug))
    if project is None:
        project = create_project(s, cfg.project.name, cfg.project.slug, actor, cfg.project.description)
    project.allow_private_cidrs = list(cfg.scope.allow_private_cidrs)
    project.network_scan_authorized = cfg.scope.network_scan_authorized
    project.evidence_metadata_only = cfg.evidence.metadata_only
    project.evidence_retention_days = cfg.evidence.retention_days
    if cfg.project.authorization.acknowledged and not project.authorization_acknowledged:
        acknowledge_authorization(s, project, cfg.project.authorization.acknowledged_by or actor, cfg.project.authorization.statement)
    for action, rules in (("include", cfg.scope.include), ("exclude", cfg.scope.exclude)):
        for r in rules:
            try:
                add_scope_rule(s, project, action, r.kind, r.pattern, r.ports, r.any_port, actor, r.note)
            except Conflict:
                pass
    for t in cfg.targets:
        try:
            add_target(s, project, t.name, t.base_url, actor)
        except Conflict:
            pass
    for a in cfg.auth_contexts:
        try:
            add_auth_context(s, project, a.name, a.secret_ref, role=a.role, kind=a.kind, header_name=a.header_name,
                             privileged=a.privileged, owned_objects=a.owned_objects, actor=actor)  # fmt: skip
        except Conflict:
            pass
    return project


# ---- imports -----------------------------------------------------------------------------
def store_import(s: Session, project: m.Project, kind: str, data: bytes, filename: str, base_url: str | None = None,
                 actor: str = "cli") -> dict[str, Any]:  # fmt: skip
    """Validate an operator-supplied document and keep it as an artifact for the next scan."""
    if kind not in IMPORT_KINDS:
        raise ValidationFailed(f"unknown import kind {kind!r}")
    result = import_document(kind, data, base_url)  # parse now so bad files fail early
    sha = hashlib.sha256(data).hexdigest()
    key = f"imports/{project.id}/{sha[:32]}.{kind}"
    get_store().put(key, data)
    art = m.ScanArtifact(project_id=project.id, kind=f"import:{kind}", name=filename[:300], object_key=key, sha256=sha, size=len(data))
    s.add(art)
    s.flush()
    audit(s, actor, "import.store", project.id, "artifact", art.id, kind=kind, sha256=sha)
    return {"artifact_id": str(art.id), "type": kind, "object_key": key, "base_url": base_url, "name": kind,
            "events": len(result.events), "warnings": result.warnings, "meta": result.meta}  # fmt: skip


# ---- scans -------------------------------------------------------------------------------
def plan_scan(s: Session, project: m.Project, profile: str = "standard", *, budgets: dict[str, Any] | None = None,
              adapters: dict[str, Any] | None = None, imports: list[dict[str, Any]] | None = None,
              stages: list[str] | None = None, actor: str = "cli", extra: dict[str, Any] | None = None) -> m.Scan:  # fmt: skip
    """Build the complete, hashed scan configuration. Nothing is sent."""
    from apisec.engine.orchestrator import select_adapters

    prof = get_profile(profile)
    if not project.authorization_acknowledged:
        raise AuthorizationNotAcknowledged("acknowledge that you are authorised to test this scope before planning a scan")
    policy = project_policy(s, project)
    if not policy.includes:
        raise ValidationFailed("the project has no include rules; define explicit scope first")
    targets = [t.base_url for t in s.scalars(select(m.Target).where(m.Target.project_id == project.id))]
    for t in targets:
        d = policy.evaluate_url(t)
        if not d.allowed:
            raise ValidationFailed(f"target {t} is outside the scope ({d.reason} {d.detail})".strip())
    if prof.contacts_target and not targets:
        raise ValidationFailed("register at least one target first")
    auth = [a.name for a in s.scalars(select(m.AuthContext).where(m.AuthContext.project_id == project.id))]
    if prof.requires_auth_contexts and not auth:
        raise ValidationFailed(f"the {profile} profile needs at least one configured auth context")
    unknown = set(budgets or {}) - set(Limits.__dataclass_fields__)
    if unknown:
        raise ValidationFailed(f"unknown budget keys: {sorted(unknown)}")
    limits = Limits.from_dict({**Limits().to_dict(), **prof.limits, **(budgets or {})})
    if not prof.contacts_target:
        limits = Limits.from_dict({**limits.to_dict(), "total_requests": 0})
    config: dict[str, Any] = {
        "config_version": 1, "apisec_version": __version__, "profile": prof.name,
        "targets": targets, "scope": policy.to_dict(), "limits": limits.to_dict(),
        "adapters": {"enabled": [], "disabled": [], "options": {}, "allow_preflight_only": False, **(adapters or {})},
        "auth_contexts": auth if prof.uses_auth_contexts else [],
        "imports": imports or [], **(extra or {}),
    }  # fmt: skip
    if stages:
        config["stages"] = stages
    selected, skipped = select_adapters(config, project.network_scan_authorized)
    config["adapters"]["selected"] = selected
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    sc = m.ScanConfig(project_id=project.id, config=config, config_hash=hashlib.sha256(canonical.encode()).hexdigest())
    s.add(sc)
    s.flush()
    scan = m.Scan(project_id=project.id, config_id=sc.id, profile=prof.name, status=ScanStatus.PLANNED.value,
                  requested_by=actor, limitations=[SECURITY_TESTING_LIMITATION, *[f"Adapter not run - {r}" for r in skipped]])  # fmt: skip
    s.add(scan)
    s.flush()
    audit(s, actor, "scan.plan", project.id, "scan", scan.id, profile=prof.name, config_hash=sc.config_hash)
    return scan


async def record_tool_versions(scan_id: uuid.UUID) -> None:
    """Pin what actually ran: adapter versions are stored with the scan configuration."""
    from apisec.infrastructure.db.session import must_get, session_scope
    from apisec.integrations.registry import get_registry

    with session_scope() as s:
        scan = must_get(s, m.Scan, scan_id)
        names = scan.config.config["adapters"].get("selected", [])
    versions = {v["name"]: {"available": v["available"], "version": v["version"]} for v in await get_registry().verify(names)}
    with session_scope() as s:
        must_get(s, m.Scan, scan_id).config.tool_versions = versions


def enqueue_scan(s: Session, scan: m.Scan, actor: str = "cli") -> None:
    if scan.status not in (ScanStatus.PLANNED.value, ScanStatus.FAILED.value):
        raise Conflict(f"scan is {scan.status}; only planned or failed scans can be started")
    scan.status = ScanStatus.QUEUED.value
    audit(s, actor, "scan.enqueue", scan.project_id, "scan", scan.id)
    # Commit first: a worker may pick the job up immediately and must be able to see the scan.
    s.commit()
    get_queue().enqueue({"type": "scan", "scan_id": str(scan.id)})


def cancel_scan(s: Session, scan: m.Scan, actor: str = "cli") -> None:
    """Kill switch: flag in the database and in the queue backend; workers poll both."""
    if ScanStatus(scan.status).terminal:
        raise Conflict(f"scan already {scan.status}")
    scan.cancel_requested = True
    if scan.status in (ScanStatus.PLANNED.value, ScanStatus.QUEUED.value):
        scan.status, scan.finished_at = ScanStatus.CANCELLED.value, utcnow()
    else:
        scan.status = ScanStatus.CANCELLING.value
    audit(s, actor, "scan.cancel", scan.project_id, "scan", scan.id)
    # Commit before signalling: the worker may finish the instant it sees the signal, and its
    # final "cancelled" must not be overwritten by this transaction's "cancelling".
    s.commit()
    get_queue().signal_cancel(str(scan.id))


def get_scan(s: Session, scan_id: str | uuid.UUID) -> m.Scan:
    try:
        scan = s.get(m.Scan, scan_id if isinstance(scan_id, uuid.UUID) else uuid.UUID(str(scan_id)))
    except ValueError:
        scan = None
    if scan is None:
        raise NotFound("scan not found")
    return scan


def scan_status(s: Session, scan: m.Scan) -> dict[str, Any]:
    execs = s.scalars(select(m.AdapterExecution).where(m.AdapterExecution.scan_id == scan.id).order_by(m.AdapterExecution.created_at)).all()
    return {
        "id": str(scan.id), "project_id": str(scan.project_id), "profile": scan.profile, "status": scan.status,
        "stage": scan.stage, "stages": scan.stages, "config_hash": scan.config.config_hash,
        "tool_versions": scan.config.tool_versions, "started_at": scan.started_at, "finished_at": scan.finished_at,
        "stats": scan.stats, "coverage": scan.coverage, "limitations": scan.limitations, "error": scan.error,
        "trace_id": scan.trace_id, "cancel_requested": scan.cancel_requested,
        "security_testing": security_testing_status(), "created_at": scan.created_at, "requested_by": scan.requested_by,
        "adapters": [{"adapter": e.adapter, "stage": e.stage, "status": e.status, "version": e.tool_version,
                      "events": e.events_count, "duration_ms": e.duration_ms, "error": e.error, "detail": e.detail} for e in execs],
    }  # fmt: skip


def list_endpoints(s: Session, project: m.Project, *, classification: str | None = None, validation: str | None = None,
                   source: str | None = None, method: str | None = None, search: str | None = None,
                   host: str | None = None, api_type: str | None = None, auth: str | None = None,
                   limit: int = 200, offset: int = 0) -> tuple[int, list[m.Endpoint]]:  # fmt: skip
    q = select(m.Endpoint).where(m.Endpoint.project_id == project.id)
    if classification:
        q = q.where((m.Endpoint.classification == classification) | (m.Endpoint.source_classification == classification))
    if validation:
        q = q.where(m.Endpoint.validation_state == validation)
    if method:
        q = q.where(m.Endpoint.method == method.upper())
    if host:
        q = q.where(m.Endpoint.host == host.lower())
    if api_type:
        q = q.where(m.Endpoint.api_type == api_type)
    if search:
        q = q.where(m.Endpoint.canonical_url.contains(search))
    if source:
        if s.get_bind().dialect.name == "postgresql":
            q = q.where(cast(m.Endpoint.sources, JSONB).contains([source]))
        else:  # the list as stored text, where the quotes keep "har" from matching "har2"; LIKE would ignore case
            q = q.where(func.instr(cast(m.Endpoint.sources, String), json.dumps(source)) > 0)
    if auth:
        from apisec.application.insights import auth_class, auth_rows

        wanted = {row.id for row in auth_rows(s, project) if auth_class(row) == auth}
    e = m.Endpoint
    # Only ids are read for the whole result; complete rows are loaded for the page that is shown.
    ids = [i for i in s.scalars(q.with_only_columns(e.id).order_by(e.host, e.path_template, e.method, e.id)) if not auth or i in wanted]
    page = ids[offset : offset + min(limit, 1000)]
    rows = {r.id: r for r in s.scalars(select(e).where(e.id.in_(page)))} if page else {}
    return len(ids), [rows[i] for i in page]


def endpoint_dict(e: m.Endpoint, observations: list[m.EndpointObservation] | None = None) -> dict[str, Any]:
    from apisec.application.insights import auth_class

    d = {
        "id": str(e.id), "auth_class": auth_class(e), "method": e.method, "method_assumed": e.method_assumed, "canonical_url": e.canonical_url,
        "original_url": e.original_url, "host": e.host, "port": e.port, "path_template": e.path_template,
        "template_evidence": e.template_evidence, "api_type": e.api_type, "classification": e.classification,
        "source_classification": e.source_classification, "validation_state": e.validation_state,
        "confidence": e.confidence, "confidence_factors": e.confidence_factors, "sources": e.sources,
        "request_content_types": e.request_content_types, "response_content_types": e.response_content_types,
        "auth_requirements": e.auth_requirements, "response_fingerprints": e.response_fingerprints,
        "spec_ref": e.spec_ref, "deprecated": e.deprecated, "first_seen": e.first_seen, "last_seen": e.last_seen,
        "parameters": [{"name": p.name, "in": p.location, "required": p.required, "type": p.schema_type,
                        "value_classes": p.value_classes, "sources": p.sources} for p in e.parameters],
    }  # fmt: skip
    if observations is not None:
        d["observations"] = [{"source": o.source, "classification": o.classification, "original_url": o.original_url,
                              "query": o.query, "status_code": o.status_code, "observed_at": o.observed_at,
                              "source_timestamp": o.source_timestamp, "discovery_event_id": str(o.discovery_event_id) if o.discovery_event_id else None}
                             for o in observations]  # fmt: skip
    return d


def project_counts(s: Session, project: m.Project) -> dict[str, int]:
    def count(model: Any) -> int:
        return int(s.scalar(select(func.count()).select_from(model).where(model.project_id == project.id)) or 0)

    return {"targets": count(m.Target), "scope_rules": count(m.ScopeRule), "assets": count(m.Asset),
            "endpoints": count(m.Endpoint), "scans": count(m.Scan), "findings": count(m.Finding)}  # fmt: skip


# ---- reports -----------------------------------------------------------------------------
def generate_report(s: Session, scan: m.Scan, fmt: str, actor: str = "cli") -> m.ScanArtifact:
    """Render a report from persisted data and keep it as a downloadable artifact."""
    from apisec.reporting.builder import build_report
    from apisec.reporting.renderers import FORMATS, render

    if fmt not in FORMATS:
        raise ValidationFailed(f"unknown report format {fmt!r}; choose one of {sorted(FORMATS)}")
    data = render(fmt, build_report(s, scan))
    content_type, ext = FORMATS[fmt]
    art_id = uuid.uuid4()
    key = f"reports/{scan.project_id}/{scan.id}/{art_id}.{ext}"
    get_store().put(key, data, content_type)
    art = m.ScanArtifact(id=art_id, project_id=scan.project_id, scan_id=scan.id, kind=f"report:{fmt}",
                         name=f"apisec-{scan.id}.{ext}", content_type=content_type, object_key=key,
                         sha256=hashlib.sha256(data).hexdigest(), size=len(data))  # fmt: skip
    s.add(art)
    s.flush()
    audit(s, actor, "report.generate", scan.project_id, "artifact", art.id, format=fmt, sha256=art.sha256)
    return art


def read_artifact(s: Session, artifact: m.ScanArtifact, actor: str) -> bytes:
    data = get_store().get(artifact.object_key)
    audit(s, actor, "artifact.download", artifact.project_id, "artifact", artifact.id, kind=artifact.kind)
    return data


def list_scans(s: Session, project: m.Project, limit: int = 50, offset: int = 0) -> tuple[int, list[m.Scan]]:
    total = int(s.scalar(select(func.count()).select_from(m.Scan).where(m.Scan.project_id == project.id)) or 0)
    rows = s.scalars(select(m.Scan).where(m.Scan.project_id == project.id).order_by(m.Scan.created_at.desc())
                     .limit(min(limit, 200)).offset(offset)).all()  # fmt: skip
    return total, list(rows)


def resume_scan(s: Session, scan: m.Scan, actor: str = "cli") -> None:
    """Re-queue a failed scan; completed stages are not repeated."""
    if scan.status != ScanStatus.FAILED.value:
        raise Conflict(f"only failed scans can be resumed; this one is {scan.status}")
    enqueue_scan(s, scan, actor)


# Hard ceilings for limits requested through the API/dashboard. An operator with shell access can
# go beyond these with a configuration file; a remote API client cannot.
API_LIMIT_CEILINGS: dict[str, float] = {
    "total_requests": 50_000, "global_rps": 50, "per_host_rps": 20, "global_concurrency": 30, "per_host_concurrency": 10,
    "crawl_depth": 6, "max_response_bytes": 10 * 1024 * 1024, "scan_timeout_seconds": 6 * 3600, "max_retries": 5,
    "max_redirects": 10, "connect_timeout": 30, "read_timeout": 60, "total_timeout": 120, "max_retry_after": 120,
    "backoff_base": 10, "backoff_max": 60, "max_consecutive_errors_per_host": 100, "max_rate_limited_per_host": 50,
}  # fmt: skip
API_FORBIDDEN_LIMITS = ("allow_state_changing",)


def bounded_budgets(requested: dict[str, Any]) -> dict[str, Any]:
    """Validate limit overrides from a remote client: known keys, sane types, under the ceilings."""
    out: dict[str, Any] = {}
    for key, value in requested.items():
        if key in API_FORBIDDEN_LIMITS:
            raise ValidationFailed(f"{key} cannot be set through the API")
        if key == "allow_post_reads":
            if not isinstance(value, bool):
                raise ValidationFailed("allow_post_reads must be true or false")
            out[key] = value
            continue
        if key not in API_LIMIT_CEILINGS:
            raise ValidationFailed(f"unknown or non-overridable limit {key!r}")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ValidationFailed(f"{key} must be a non-negative number")
        if value > API_LIMIT_CEILINGS[key]:
            raise ValidationFailed(f"{key}={value} exceeds the maximum of {API_LIMIT_CEILINGS[key]}")
        out[key] = value
    return out
