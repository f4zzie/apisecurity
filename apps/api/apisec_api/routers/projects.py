"""Projects and everything scoped to a project. Every route resolves the project from the path
and checks the caller's role on it before touching data."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, File, Form, Query, Response, UploadFile
from sqlalchemy import func, select

from apisec.application import access, insights
from apisec.application import services as svc
from apisec.config.settings import get_settings
from apisec.domain.errors import NotFound, ValidationFailed
from apisec.infrastructure.db import models as m
from apisec_api import disposition
from apisec_api.deps import Admin, Analyst, CurrentActor, Db, Owner, Viewer, parse_uuid, scan_in_project
from apisec_api.schemas import (
    AuthContextIn,
    AuthorizeIn,
    MemberIn,
    PreviewIn,
    PrivateRangeIn,
    ProjectIn,
    ReportIn,
    ScanPlanIn,
    ScopeRuleIn,
    TargetIn,
)

router = APIRouter(prefix="/projects", tags=["projects"])
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]


def project_out(s: Db, p: m.Project, role: str | None = None) -> dict[str, Any]:
    return {"id": str(p.id), "name": p.name, "slug": p.slug, "description": p.description, "role": role,
            "authorization_acknowledged": p.authorization_acknowledged, "authorization_statement": p.authorization_statement,
            "authorization_acknowledged_by": p.authorization_acknowledged_by,
            "authorization_acknowledged_at": p.authorization_acknowledged_at,
            "allow_private_cidrs": p.allow_private_cidrs, "network_scan_authorized": p.network_scan_authorized, "ai_opt_out": p.ai_opt_out,
            "created_at": p.created_at, "counts": svc.project_counts(s, p)}  # fmt: skip


def page(total: int, items: list[Any], limit: int, offset: int) -> dict[str, Any]:
    return {"total": total, "limit": limit, "offset": offset, "items": items}


# ---- projects ----------------------------------------------------------------------------
@router.get("")
def list_projects(s: Db, actor: CurrentActor) -> list[dict[str, Any]]:
    return [project_out(s, p, str(access.project_role(s, actor, p.id) or "")) for p in access.visible_projects(s, actor)]


@router.post("", status_code=201)
def create_project(body: ProjectIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    p = svc.create_project(s, body.name, body.slug, actor.email, body.description)
    if actor.user_id is not None:  # the creator owns the project
        s.add(m.Role(project_id=p.id, user_id=actor.user_id, role="owner"))
        s.flush()
    return project_out(s, p, "owner")


@router.get("/{project_id}")
def get_project(project: Viewer, s: Db, actor: CurrentActor) -> dict[str, Any]:
    return project_out(s, project, str(access.project_role(s, actor, project.id) or ""))


@router.delete("/{project_id}", status_code=204)
def delete_project(project: Owner, s: Db, actor: CurrentActor) -> Response:
    running = s.scalar(
        select(func.count())
        .select_from(m.Scan)
        .where(m.Scan.project_id == project.id, m.Scan.status.in_(("running", "queued", "cancelling")))
    )
    if running:
        from apisec.domain.errors import Conflict

        raise Conflict("cancel the project's running scans before deleting it")
    svc.audit(s, actor.email, "project.delete", None, "project", project.id, slug=project.slug)
    s.delete(project)
    return Response(status_code=204)


@router.post("/{project_id}/authorization")
def authorize(project: Admin, body: AuthorizeIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    svc.acknowledge_authorization(s, project, actor.email, body.statement)
    return project_out(s, project)


@router.get("/{project_id}/members")
def list_members(project: Viewer, s: Db) -> list[dict[str, str]]:
    return access.members(s, project)


@router.put("/{project_id}/members")
def set_member(project: Admin, body: MemberIn, s: Db, actor: CurrentActor) -> dict[str, str]:
    row = access.set_member(s, actor, project, body.email, body.role)
    return {"user_id": str(row.user_id), "role": row.role}


@router.delete("/{project_id}/members/{user_id}", status_code=204)
def remove_member(project: Admin, user_id: str, s: Db, actor: CurrentActor) -> Response:
    access.remove_member(s, actor, project, parse_uuid(user_id, "member"))
    return Response(status_code=204)


# ---- targets and scope -------------------------------------------------------------------
@router.get("/{project_id}/targets")
def list_targets(project: Viewer, s: Db) -> list[dict[str, Any]]:
    rows = s.scalars(select(m.Target).where(m.Target.project_id == project.id).order_by(m.Target.created_at))
    return [{"id": str(t.id), "name": t.name, "base_url": t.base_url, "created_at": t.created_at} for t in rows]


@router.post("/{project_id}/targets", status_code=201)
def add_target(project: Admin, body: TargetIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    t = svc.add_target(s, project, body.name or body.base_url, body.base_url, actor.email)
    return {"id": str(t.id), "name": t.name, "base_url": t.base_url}


@router.delete("/{project_id}/targets/{target_id}", status_code=204)
def delete_target(project: Admin, target_id: str, s: Db, actor: CurrentActor) -> Response:
    t = s.get(m.Target, parse_uuid(target_id, "target"))
    if t is None or t.project_id != project.id:
        raise NotFound("target not found")
    svc.audit(s, actor.email, "target.delete", project.id, "target", t.id, base_url=t.base_url)
    s.delete(t)
    return Response(status_code=204)


@router.get("/{project_id}/scope")
def get_scope(project: Viewer, s: Db) -> dict[str, Any]:
    rows = s.scalars(select(m.ScopeRule).where(m.ScopeRule.project_id == project.id).order_by(m.ScopeRule.created_at))
    return {"rules": [{"id": str(r.id), "action": r.action, "kind": r.kind, "pattern": r.pattern, "ports": r.ports,
                       "any_port": r.any_port, "note": r.note} for r in rows],
            "allow_private_cidrs": project.allow_private_cidrs}  # fmt: skip


@router.post("/{project_id}/scope/rules", status_code=201)
def add_rule(project: Admin, body: ScopeRuleIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    r = svc.add_scope_rule(s, project, body.action, body.kind, body.pattern, body.ports, body.any_port, actor.email, body.note)
    return {"id": str(r.id), "action": r.action, "kind": r.kind, "pattern": r.pattern, "ports": r.ports, "any_port": r.any_port}


@router.delete("/{project_id}/scope/rules/{rule_id}", status_code=204)
def delete_rule(project: Admin, rule_id: str, s: Db, actor: CurrentActor) -> Response:
    r = s.get(m.ScopeRule, parse_uuid(rule_id, "rule"))
    if r is None or r.project_id != project.id:
        raise NotFound("rule not found")
    svc.audit(s, actor.email, "scope.rule_delete", project.id, "scope_rule", r.id, rule_action=r.action, pattern=r.pattern)
    s.delete(r)
    return Response(status_code=204)


@router.post("/{project_id}/scope/private-ranges")
def allow_private(project: Owner, body: PrivateRangeIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    """Permit a private/loopback lab range. Owner only: this widens what scans may reach."""
    import ipaddress

    try:
        net = str(ipaddress.ip_network(body.cidr, strict=False))
    except ValueError:
        raise ValidationFailed(f"invalid CIDR {body.cidr!r}") from None
    project.allow_private_cidrs = sorted({*project.allow_private_cidrs, net})
    svc.audit(s, actor.email, "scope.allow_private", project.id, "project", project.id, cidr=net)
    return {"allow_private_cidrs": project.allow_private_cidrs}


@router.post("/{project_id}/scope/preview")
def preview(project: Viewer, body: PreviewIn, s: Db) -> dict[str, Any]:
    """Evaluate the scope against the targets and any extra URLs. Sends nothing."""
    return svc.scope_preview(s, project, body.urls)


# ---- synthetic identities ----------------------------------------------------------------
@router.get("/{project_id}/auth-contexts")
def list_auth_contexts(project: Analyst, s: Db) -> list[dict[str, Any]]:
    rows = s.scalars(select(m.AuthContext).where(m.AuthContext.project_id == project.id).order_by(m.AuthContext.name))
    # the credential itself is never returned, only how it is referenced
    return [{"id": str(a.id), "name": a.name, "role": a.role, "kind": a.kind, "header_name": a.header_name,
             "secret_ref": a.secret_ref, "privileged": a.privileged, "owned_objects": a.owned_objects} for a in rows]  # fmt: skip


@router.post("/{project_id}/auth-contexts", status_code=201)
def add_auth_context(project: Admin, body: AuthContextIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    a = svc.add_auth_context(s, project, body.name, body.secret_ref, body.secret_value, role=body.role, kind=body.kind,
                             header_name=body.header_name, privileged=body.privileged, owned_objects=body.owned_objects,
                             actor=actor.email)  # fmt: skip
    return {"id": str(a.id), "name": a.name, "secret_ref": a.secret_ref}


# ---- imports -----------------------------------------------------------------------------
@router.post("/{project_id}/imports", status_code=201)
def upload_import(project: Analyst, s: Db, actor: CurrentActor, kind: Annotated[str, Form()],
                        file: Annotated[UploadFile, File()], base_url: Annotated[str | None, Form()] = None) -> dict[str, Any]:  # fmt: skip
    """Upload a specification or proxy capture. It is parsed (never executed) and kept for scans."""
    limit = get_settings().max_import_bytes
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise ValidationFailed(f"file is larger than the {limit} byte import limit")
    r = svc.store_import(s, project, kind, data, file.filename or kind, base_url or None, actor.email)
    return {k: r[k] for k in ("artifact_id", "type", "events", "warnings", "meta", "base_url")}


@router.get("/{project_id}/imports")
def list_imports(project: Viewer, s: Db) -> list[dict[str, Any]]:
    rows = s.scalars(select(m.ScanArtifact).where(m.ScanArtifact.project_id == project.id, m.ScanArtifact.kind.like("import:%"))
                     .order_by(m.ScanArtifact.created_at.desc()))  # fmt: skip
    return [{"id": str(a.id), "kind": a.kind.split(":", 1)[1], "name": a.name, "sha256": a.sha256, "size": a.size,
             "created_at": a.created_at} for a in rows]  # fmt: skip


# ---- scans -------------------------------------------------------------------------------
def _scan_summary(sc: m.Scan) -> dict[str, Any]:
    cov = sc.coverage or {}
    return {"id": str(sc.id), "profile": sc.profile, "status": sc.status, "stage": sc.stage, "requested_by": sc.requested_by,
            "created_at": sc.created_at, "started_at": sc.started_at, "finished_at": sc.finished_at,
            "endpoints_total": cov.get("endpoints_total"), "endpoints_validated": cov.get("endpoints_validated"),
            "requests_used": (sc.stats or {}).get("requests_used"), "error": sc.error}  # fmt: skip


@router.get("/{project_id}/scans")
def list_scans(project: Viewer, s: Db, limit: Limit = 50, offset: Offset = 0) -> dict[str, Any]:
    total, rows = svc.list_scans(s, project, limit, offset)
    return page(total, [_scan_summary(x) for x in rows], limit, offset)


@router.post("/{project_id}/scans", status_code=201)
def plan_scan(project: Analyst, body: ScanPlanIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    """Plan a scan (and optionally start it). Limits can only be set within the server's bounds
    and every request the scan sends still goes through the scope policy and its budget."""
    imports = []
    for imp_id in body.import_ids:
        art = s.get(m.ScanArtifact, parse_uuid(imp_id, "import"))
        if art is None or art.project_id != project.id or not art.kind.startswith("import:"):
            raise NotFound("import not found")
        kind = art.kind.split(":", 1)[1]
        targets = [t.base_url for t in s.scalars(select(m.Target).where(m.Target.project_id == project.id))]
        imports.append({"type": kind, "object_key": art.object_key, "name": kind,
                        "base_url": targets[0].rstrip("/") if targets and kind in ("openapi", "postman", "graphql", "grpc") else None})  # fmt: skip
    scan = svc.plan_scan(s, project, body.profile, budgets=svc.bounded_budgets(body.budgets), imports=imports,
                         stages=body.stages or None, actor=actor.email,
                         adapters={"enabled": body.enable, "disabled": body.disable, "options": body.adapter_options})  # fmt: skip
    if body.start:
        svc.enqueue_scan(s, scan, actor.email)
    return svc.scan_status(s, scan)


@router.get("/{project_id}/scans/{scan_id}")
def scan_status(project: Viewer, scan_id: str, s: Db) -> dict[str, Any]:
    return svc.scan_status(s, scan_in_project(s, project, scan_id))


@router.post("/{project_id}/scans/{scan_id}/start")
def start_scan(project: Analyst, scan_id: str, s: Db, actor: CurrentActor) -> dict[str, Any]:
    scan = scan_in_project(s, project, scan_id)
    svc.enqueue_scan(s, scan, actor.email)
    return svc.scan_status(s, scan)


@router.post("/{project_id}/scans/{scan_id}/cancel")
def cancel_scan(project: Analyst, scan_id: str, s: Db, actor: CurrentActor) -> dict[str, Any]:
    scan = scan_in_project(s, project, scan_id)
    svc.cancel_scan(s, scan, actor.email)
    s.refresh(scan)
    return svc.scan_status(s, scan)


@router.post("/{project_id}/scans/{scan_id}/resume")
def resume_scan(project: Analyst, scan_id: str, s: Db, actor: CurrentActor) -> dict[str, Any]:
    scan = scan_in_project(s, project, scan_id)
    svc.resume_scan(s, scan, actor.email)
    return svc.scan_status(s, scan)


@router.get("/{project_id}/scans/{scan_id}/coverage")
def scan_coverage(project: Viewer, scan_id: str, s: Db) -> dict[str, Any]:
    scan = scan_in_project(s, project, scan_id)
    st = svc.scan_status(s, scan)
    return {"scan_id": st["id"], "status": st["status"], "coverage": st["coverage"], "limitations": st["limitations"],
            "security_testing": st["security_testing"]}  # fmt: skip


# ---- reports -----------------------------------------------------------------------------
@router.post("/{project_id}/scans/{scan_id}/reports", status_code=201)
def create_report(project: Analyst, scan_id: str, body: ReportIn, s: Db, actor: CurrentActor) -> dict[str, Any]:
    art = svc.generate_report(s, scan_in_project(s, project, scan_id), body.format, actor.email)
    return {"id": str(art.id), "format": body.format, "name": art.name, "size": art.size, "sha256": art.sha256,
            "created_at": art.created_at}  # fmt: skip


@router.get("/{project_id}/scans/{scan_id}/reports")
def list_reports(project: Viewer, scan_id: str, s: Db) -> list[dict[str, Any]]:
    scan = scan_in_project(s, project, scan_id)
    rows = s.scalars(select(m.ScanArtifact).where(m.ScanArtifact.scan_id == scan.id, m.ScanArtifact.kind.like("report:%"))
                     .order_by(m.ScanArtifact.created_at.desc()))  # fmt: skip
    return [{"id": str(a.id), "format": a.kind.split(":", 1)[1], "name": a.name, "size": a.size, "sha256": a.sha256,
             "created_at": a.created_at} for a in rows]  # fmt: skip


@router.get("/{project_id}/reports/{artifact_id}/download")
def download_report(project: Viewer, artifact_id: str, s: Db, actor: CurrentActor) -> Response:
    """Download a generated report. The object key comes from the database row for this project,
    never from the request, and every download is audited."""
    art = s.get(m.ScanArtifact, parse_uuid(artifact_id, "report"))
    if art is None or art.project_id != project.id or not art.kind.startswith("report:"):
        raise NotFound("report not found")
    data = svc.read_artifact(s, art, actor.email)
    return Response(data, media_type=art.content_type, headers={
        "Content-Disposition": disposition.attachment(art.name), "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'", "Cache-Control": "no-store",
    })  # fmt: skip


# ---- inventory ---------------------------------------------------------------------------
@router.get("/{project_id}/endpoints")
def list_endpoints(project: Viewer, s: Db, classification: str | None = None, validation: str | None = None,
                   source: str | None = None, method: str | None = None,
                   search: Annotated[str | None, Query(max_length=200)] = None,
                   host: str | None = None, api_type: str | None = None, auth: str | None = None,
                   limit: Limit = 100, offset: Offset = 0) -> dict[str, Any]:  # fmt: skip
    total, rows = svc.list_endpoints(s, project, classification=classification, validation=validation, source=source,
                                     method=method, search=search, host=host, api_type=api_type, auth=auth, limit=limit, offset=offset)  # fmt: skip
    return page(total, [svc.endpoint_dict(e) for e in rows], limit, offset)


@router.get("/{project_id}/endpoints/facets")
def endpoint_facets(project: Viewer, s: Db) -> dict[str, Any]:
    """Counts for the inventory filters."""
    return insights.inventory_facets(s, project)


@router.get("/{project_id}/endpoints/{endpoint_id}")
def endpoint_detail(project: Viewer, endpoint_id: str, s: Db) -> dict[str, Any]:
    """One endpoint with its full provenance: every observation and the raw event behind it."""
    e = s.get(m.Endpoint, parse_uuid(endpoint_id, "endpoint"))
    if e is None or e.project_id != project.id:
        raise NotFound("endpoint not found")
    obs = s.scalars(select(m.EndpointObservation).where(m.EndpointObservation.endpoint_id == e.id)
                    .order_by(m.EndpointObservation.observed_at).limit(500)).all()  # fmt: skip
    d = svc.endpoint_dict(e, list(obs))
    event_ids = [o.discovery_event_id for o in obs if o.discovery_event_id]
    events = {ev.id: ev for ev in s.scalars(select(m.DiscoveryEvent).where(m.DiscoveryEvent.id.in_(event_ids)))} if event_ids else {}
    for o, row in zip(obs, d["observations"], strict=True):
        ev = events.get(o.discovery_event_id) if o.discovery_event_id else None
        row["scan_id"] = str(o.scan_id) if o.scan_id else None
        row["event"] = {"kind": ev.kind, "url": ev.url, "method": ev.method, "raw": ev.payload.get("raw", {}),
                        "content_hash": ev.content_hash} if ev else None  # fmt: skip
    d["request_schemas"] = [{"content_type": r.content_type, "source": r.source, "schema": r.schema}
                            for r in s.scalars(select(m.RequestSchema).where(m.RequestSchema.endpoint_id == e.id))]  # fmt: skip
    d["response_schemas"] = [{"status": r.status_code, "content_type": r.content_type, "source": r.source, "schema": r.schema}
                             for r in s.scalars(select(m.ResponseSchema).where(m.ResponseSchema.endpoint_id == e.id))]  # fmt: skip
    d["history"] = insights.endpoint_history(s, e)
    d["related"] = insights.related(s, project, e)
    d["auth_class_description"] = insights.AUTH_CLASSES[d["auth_class"]]
    return d


# ---- analysis of the stored inventory (sends nothing) --------------------------------------
@router.get("/{project_id}/insights/structure")
def structure(project: Viewer, s: Db) -> dict[str, Any]:
    """Endpoints grouped by host and resource, with identifiers several resources share."""
    return insights.structure(s, project)


@router.get("/{project_id}/insights/auth")
def auth_insight(project: Viewer, s: Db) -> dict[str, Any]:
    return insights.auth_summary(s, project)


@router.get("/{project_id}/insights/owasp")
def owasp_insight(project: Viewer, s: Db) -> dict[str, Any]:
    """OWASP API Top 10 reference map. Not a test result."""
    return insights.owasp_matrix(s, project)


@router.get("/{project_id}/insights/timeline")
def timeline(project: Viewer, s: Db, limit: Annotated[int, Query(ge=1, le=100)] = 30) -> list[dict[str, Any]]:
    return insights.timeline(s, project, limit)


@router.get("/{project_id}/insights/compare")
def compare(project: Viewer, s: Db, base: str, other: str) -> dict[str, Any]:
    """What one scan observed that another did not. Both must belong to this project."""
    return insights.compare_scans(s, project, scan_in_project(s, project, base), scan_in_project(s, project, other))


@router.get("/{project_id}/insights/drift")
def drift(project: Viewer, s: Db, import_id: str) -> dict[str, Any]:
    """Compare the inventory with an imported OpenAPI document."""
    art = s.get(m.ScanArtifact, parse_uuid(import_id, "import"))
    if art is None or art.project_id != project.id:
        raise NotFound("OpenAPI import not found")
    return insights.spec_drift(s, project, art)


@router.get("/{project_id}/assets")
def list_assets(project: Viewer, s: Db) -> list[dict[str, Any]]:
    rows = s.scalars(select(m.Asset).where(m.Asset.project_id == project.id).order_by(m.Asset.host, m.Asset.port))
    return [{"id": str(a.id), "host": a.host, "port": a.port, "scheme": a.scheme, "ips": a.ips, "sources": a.sources,
             "in_scope": a.in_scope, "meta": a.meta, "first_seen": a.first_seen, "last_seen": a.last_seen} for a in rows]  # fmt: skip


@router.get("/{project_id}/findings")
def list_findings(project: Viewer) -> dict[str, Any]:
    """Reserved. Findings come from security tests, and none are implemented."""
    from apisec.testing.status import security_testing_status

    return {"total": 0, "items": [], "security_testing": security_testing_status()}


@router.get("/{project_id}/audit")
def audit_log(project: Admin, s: Db, limit: Limit = 100, offset: Offset = 0) -> dict[str, Any]:
    q = select(m.AuditEvent).where(m.AuditEvent.project_id == project.id)
    total = int(s.scalar(select(func.count()).select_from(q.subquery())) or 0)
    rows = s.scalars(q.order_by(m.AuditEvent.created_at.desc()).limit(limit).offset(offset))
    return page(total, [{"id": str(a.id), "at": a.created_at, "actor": a.actor, "action": a.action,
                         "resource_type": a.resource_type, "resource_id": a.resource_id, "detail": a.detail} for a in rows],
                limit, offset)  # fmt: skip
