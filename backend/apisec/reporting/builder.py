"""Assemble one report document from persisted data. Every renderer consumes this structure."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from apisec import __version__
from apisec.application import services as svc
from apisec.domain.events import utcnow
from apisec.domain.redaction import Redactor
from apisec.infrastructure.db import models as m
from apisec.infrastructure.db.session import must_get
from apisec.testing.status import security_testing_status

REPORT_SCHEMA_VERSION = "1.0"
VALIDATED_STATES = ("live", "auth_required")


def build_report(s: Session, scan: m.Scan) -> dict[str, Any]:
    project = must_get(s, m.Project, scan.project_id)
    cfg = scan.config.config
    status = svc.scan_status(s, scan)
    endpoints = list(s.scalars(select(m.Endpoint).where(m.Endpoint.project_id == project.id)
                               .order_by(m.Endpoint.host, m.Endpoint.path_template, m.Endpoint.method)))  # fmt: skip
    seen_in_scan = set(s.scalars(select(m.EndpointObservation.endpoint_id).where(m.EndpointObservation.scan_id == scan.id)))
    assets = list(s.scalars(select(m.Asset).where(m.Asset.project_id == project.id).order_by(m.Asset.host, m.Asset.port)))
    imports = list(s.scalars(select(m.ScanArtifact).where(m.ScanArtifact.project_id == project.id, m.ScanArtifact.kind.like("import:%"))))
    used_keys = {i.get("object_key") for i in cfg.get("imports", [])}
    ep_rows = []
    for e in endpoints:
        d = svc.endpoint_dict(e)
        d["observed_in_this_scan"] = e.id in seen_in_scan
        d["validated"] = e.validation_state in VALIDATED_STATES
        ep_rows.append(d)
    validated = [e for e in ep_rows if e["validated"]]
    doc = {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": utcnow(),
        "generator": {"name": "APIsec", "version": __version__},
        "security_testing": security_testing_status(),
        "project": {"id": str(project.id), "name": project.name, "slug": project.slug,
                    "authorization_acknowledged_by": project.authorization_acknowledged_by,
                    "authorization_acknowledged_at": project.authorization_acknowledged_at,
                    "authorization_statement": project.authorization_statement},
        "scan": {"id": status["id"], "profile": status["profile"], "status": status["status"],
                 "started_at": status["started_at"], "finished_at": status["finished_at"],
                 "requested_by": scan.requested_by, "stages": status["stages"], "error": status["error"],
                 "trace_id": status["trace_id"]},
        "reproducibility": {"config_hash": status["config_hash"], "config_version": cfg.get("config_version"),
                            "apisec_version": cfg.get("apisec_version"), "tool_versions": status["tool_versions"],
                            "limits": cfg.get("limits", {}), "adapters_selected": cfg.get("adapters", {}).get("selected", [])},
        "scope": {"include": [r for r in cfg["scope"]["rules"] if r["action"] == "include"],
                  "exclude": [r for r in cfg["scope"]["rules"] if r["action"] == "exclude"],
                  "allow_private_cidrs": cfg["scope"].get("allow_private_cidrs", []), "targets": cfg.get("targets", [])},
        "adapters": status["adapters"],
        "imports": [{"name": i.name, "kind": i.kind.split(":", 1)[1], "sha256": i.sha256, "size": i.size,
                     "used_by_this_scan": i.object_key in used_keys} for i in imports],
        "assets": [{"host": a.host, "port": a.port, "scheme": a.scheme, "ips": a.ips, "sources": a.sources,
                    "in_scope": a.in_scope, "first_seen": a.first_seen, "last_seen": a.last_seen} for a in assets],
        "endpoints": ep_rows,
        "summary": {
            "endpoints_discovered": len(ep_rows), "endpoints_validated": len(validated),
            "endpoints_unvalidated": len(ep_rows) - len(validated),
            "endpoints_from_imports_only": sum(1 for e in ep_rows if e["source_classification"] == "spec_defined" and not e["validated"]),
            "assets": len(assets), "confirmed_security_findings": None,
            "confirmed_security_findings_note": "Not applicable: no security tests were run.",
        },
        "coverage": status["coverage"],
        "limitations": status["limitations"],
        "stats": status["stats"],
    }  # fmt: skip
    # Defence in depth: stored data is already redacted, but a report leaves the system.
    return Redactor(pii=()).data(_plain(doc))


def _plain(value: Any) -> Any:
    """Make the document JSON-native (datetimes -> ISO strings) so redaction and rendering agree."""
    import json

    return json.loads(json.dumps(value, default=lambda o: o.isoformat() if hasattr(o, "isoformat") else str(o)))
