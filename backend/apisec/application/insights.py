"""Read-only analysis of a project's stored inventory. Nothing here sends a request.

Everything is derived from rows a scan or an import already wrote. None of it is security testing:
these functions describe what was discovered and say what was not looked at.
"""

from __future__ import annotations

import heapq
import re
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from functools import lru_cache
from typing import Any, cast
from urllib.parse import urlsplit

from sqlalchemy import String, func, select, type_coerce
from sqlalchemy.orm import Session

from apisec.domain.enums import OWASP_TITLES, STATE_CHANGING_METHODS, ValidationState
from apisec.domain.errors import NotFound, ValidationFailed
from apisec.domain.templates import normalize_placeholders
from apisec.infrastructure.db import models as m
from apisec.infrastructure.object_store import get_store
from apisec.recon.importers.openapi import import_openapi
from apisec.testing.status import security_testing_status

AUTH_CLASSES = {
    "observed_required": "A request without credentials was refused (401 or 403).",
    "declared_but_open": "A specification or capture shows authentication, but a request without credentials got a 2xx response.",
    "declared": "A specification or capture shows authentication; not confirmed by a request.",
    "open": "A request without credentials got a 2xx response, and nothing declares authentication.",
    "unknown": "Nothing recorded says whether authentication is needed.",
}
LIST_LIMIT = 500
SAMPLE = 25
Params = list[tuple[str, str, list[str]]]
_named = lru_cache(maxsize=8192)(lambda pattern, name: bool(pattern.search(name)))  # the same few parameter names, thousands of times
_VERSION = re.compile(r"^v\d+(?:[._-]\d+)*$", re.I)
_PLACEHOLDER = re.compile(r"\{[^{}/]+\}")
_IDENTIFIER = re.compile(r"(?:^|[_-])(?:id|uuid|guid|slug|key|number|no)$|(?<=[a-z])(?:Id|ID|Uuid|UUID|Key)$")


# ---- per-endpoint facts ------------------------------------------------------------------
def auth_schemes(requirements: list[str]) -> list[str]:
    """The named schemes, without the markers that say something about them."""
    return [a for a in requirements if a not in ("observed:required", "none", "optional")]


def declared_auth(requirements: list[str]) -> list[str]:
    """Schemes a specification or capture says are needed. The OpenAPI importer writes "none" for an operation
    documented as public, and "optional" next to the schemes where credentials may be left out: neither is a requirement."""
    return [] if "optional" in requirements else auth_schemes(requirements)


def auth_class(e: m.Endpoint) -> str:
    """Reads three columns only, so a row of just those will do."""
    declared = declared_auth(e.auth_requirements)
    if "observed:required" in e.auth_requirements:
        return "observed_required"
    fp = e.response_fingerprints or {}
    answered = e.validation_state == ValidationState.LIVE.value and not fp.get("identity") and 200 <= int(fp.get("status") or 0) < 300
    if answered:
        return "declared_but_open" if declared else "open"
    return "declared" if declared else "unknown"


def auth_rows(s: Session, project: m.Project) -> Any:
    """Only what `auth_class` reads, with the endpoint's id."""
    e = m.Endpoint
    return s.execute(select(e.id, e.auth_requirements, e.validation_state, e.response_fingerprints).where(e.project_id == project.id))


def resource_of(path_template: str) -> str:
    """The first path segment that names something: skips `api`, versions and placeholders."""
    for seg in path_template.split("/"):
        if seg and seg.lower() not in ("api", "rest") and not _VERSION.match(seg) and not _PLACEHOLDER.fullmatch(seg):
            return seg
    return "/"


def versions_of(path_template: str) -> list[str]:
    return [seg.lower() for seg in path_template.split("/") if _VERSION.match(seg)]


_E = m.Endpoint
_LIGHT = (_E.id, _E.method, _E.scheme, _E.host, _E.port, _E.path_template, _E.api_type, _E.classification, _E.validation_state, _E.sources,
          _E.request_content_types, _E.auth_requirements, _E.response_fingerprints, _E.deprecated)  # fmt: skip


def _raw(column: Any) -> Any:
    """An id as the driver returns it. Making a UUID object of each one dominates a query over a large inventory."""
    return type_coerce(column, String)


def _uuid(raw: Any) -> uuid.UUID:
    return raw if isinstance(raw, uuid.UUID) else uuid.UUID(str(raw))


def _rows(s: Session, query: Any) -> list[m.Endpoint]:
    return cast(list[m.Endpoint], s.execute(query).all())


def all_endpoints(s: Session, project: m.Project, *, dates: bool = False) -> list[m.Endpoint]:
    """Every endpoint in inventory order, as plain rows of the columns analysis reads (`dates` adds first and last seen).

    An inventory can hold tens of thousands of endpoints. The rows have no `parameters`: see `parameters_of`.
    """
    columns = (*_LIGHT, _E.first_seen, _E.last_seen) if dates else _LIGHT
    return _rows(s, select(*columns).where(_E.project_id == project.id).order_by(_E.host, _E.path_template, _E.method, _E.id))


def parameters_of(s: Session, project: m.Project, *, sources: bool = False) -> dict[uuid.UUID, Params]:
    """endpoint -> (name, location, sources) of each parameter. Sources are left empty unless asked for."""
    p = m.Parameter
    out: dict[Any, Params] = defaultdict(list)
    columns = (_raw(p.endpoint_id), p.name, p.location, *((p.sources,) if sources else ()))
    q = select(*columns).join(_E, _E.id == p.endpoint_id).where(_E.project_id == project.id)
    for endpoint_id, name, location, *found in s.execute(q):
        out[endpoint_id].append((name, location, found[0] if found else []))
    return {_uuid(k): v for k, v in out.items()}


def names_only(parameters: dict[uuid.UUID, Params]) -> dict[uuid.UUID, list[str]]:
    return {k: [name for name, _, _ in v] for k, v in parameters.items()}


def brief(e: m.Endpoint) -> dict[str, Any]:
    return {"id": str(e.id), "method": e.method, "host": e.host, "path_template": e.path_template, "validation_state": e.validation_state,
            "auth_class": auth_class(e)}  # fmt: skip


# ---- grouping and graph ------------------------------------------------------------------
def structure(s: Session, project: m.Project) -> dict[str, Any]:
    """Hosts, the resources under them, and identifiers that several resources share.

    A shared identifier is a parameter name used by more than one resource (for example `order_id`).
    It is a naming match, not proof that the resources are related.
    """
    groups: dict[tuple[str, str], list[m.Endpoint]] = defaultdict(list)
    for e in all_endpoints(s, project):
        groups[(e.host, resource_of(e.path_template))].append(e)
    users: dict[str, set[tuple[str, str]]] = defaultdict(set)
    names = names_only(parameters_of(s, project))
    out = []
    for (host, name), rows in sorted(groups.items()):
        gid = f"{host}|{name}"
        for e in rows:
            for p in names.get(e.id, ()):
                if _named(_IDENTIFIER, p) and p.lower() not in ("id", "uuid", "guid", "slug", "key", "number", "no"):
                    users[p.lower()].add((host, name))
        out.append({"id": gid, "host": host, "name": name, "count": len(rows), "methods": sorted({e.method for e in rows}),
                    "auth": dict(Counter(auth_class(e) for e in rows)), "endpoints": [brief(e) for e in rows[:100]]})  # fmt: skip
    links = [{"identifier": k, "groups": sorted(f"{h}|{n}" for h, n in v)} for k, v in sorted(users.items()) if len(v) > 1]
    return {"groups": out, "shared_identifiers": links[:200]}


def related(s: Session, project: m.Project, endpoint: m.Endpoint, limit: int = 25) -> list[dict[str, Any]]:
    """Other endpoints of the same resource on the same host."""
    name = resource_of(endpoint.path_template)
    e = m.Endpoint
    near = select(*_LIGHT).where(e.project_id == project.id, e.host == endpoint.host, e.id != endpoint.id)
    if name != "/":
        near = near.where(e.path_template.contains(f"/{name}", autoescape=True))
    rows = [x for x in _rows(s, near.order_by(e.path_template, e.method)) if resource_of(x.path_template) == name]
    return [brief(e) for e in rows[:limit]]


def auth_summary(s: Session, project: m.Project) -> dict[str, Any]:
    rows = all_endpoints(s, project)
    hosts: dict[str, Counter[str]] = defaultdict(Counter)
    schemes: Counter[str] = Counter()
    for e in rows:
        hosts[e.host][auth_class(e)] += 1
        schemes.update(auth_schemes(e.auth_requirements))
    return {"classes": [{"key": k, "description": d, "count": sum(h[k] for h in hosts.values())} for k, d in AUTH_CLASSES.items()],
            "hosts": [{"host": h, **{k: c[k] for k in AUTH_CLASSES}} for h, c in sorted(hosts.items())],
            "schemes": dict(schemes.most_common()),
            "review": [brief(e) for e in rows if auth_class(e) == "declared_but_open"][:100]}  # fmt: skip


# ---- change over time --------------------------------------------------------------------
def _observed(s: Session, scan_id: uuid.UUID) -> tuple[set[Any], dict[Any, int]]:
    """Raw ids of the endpoints a scan observed, and the last status APIsec's own validator recorded for each."""
    o = m.EndpointObservation
    seen: set[Any] = set()
    codes: dict[Any, int] = {}
    rows = select(_raw(o.endpoint_id), o.source, o.status_code).where(o.scan_id == scan_id).order_by(o.observed_at, o.created_at)
    for endpoint_id, source, code in s.execute(rows):
        seen.add(endpoint_id)
        if code is not None and source == "apisec-validator":
            codes[endpoint_id] = code
    return seen, codes


def _inventory_order(s: Session, project: m.Project) -> Callable[[Iterable[Any], int], list[Any]]:
    """A function returning the first `n` of some raw endpoint ids, in inventory order."""
    ids = s.scalars(select(_raw(_E.id)).where(_E.project_id == project.id).order_by(_E.host, _E.path_template, _E.method, _E.id))
    rank = {i: n for n, i in enumerate(ids)}
    return lambda found, n: heapq.nsmallest(n, (i for i in found if i in rank), key=rank.__getitem__)


def _briefs(s: Session, raw_ids: Iterable[Any]) -> dict[Any, dict[str, Any]]:
    wanted = {_uuid(i): i for i in raw_ids}
    return {wanted[x.id]: brief(x) for x in _rows(s, select(*_LIGHT).where(_E.id.in_(wanted)))} if wanted else {}


def _scan_brief(sc: m.Scan) -> dict[str, Any]:
    return {"id": str(sc.id), "profile": sc.profile, "status": sc.status, "created_at": sc.created_at, "finished_at": sc.finished_at}


def compare_scans(s: Session, project: m.Project, base: m.Scan, other: m.Scan) -> dict[str, Any]:
    if base.id == other.id:
        raise ValidationFailed("choose two different scans")
    if base.created_at > other.created_at:  # the older one is always the starting point, or "added" would mean "gone"
        base, other = other, base
    (a, before), (b, after) = _observed(s, base.id), _observed(s, other.id)
    changed = [i for i, code in after.items() if before.get(i, code) != code]
    first = _inventory_order(s, project)
    added, missing, differs = first(b - a, LIST_LIMIT), first(a - b, LIST_LIMIT), first(changed, LIST_LIMIT)
    eps = _briefs(s, {*added, *missing, *differs})
    caveats = []
    if base.profile != other.profile:
        caveats.append(f"The scans used different profiles ({base.profile} and {other.profile}), so they did not look in the same places.")
    if base.config.config_hash != other.config.config_hash:
        caveats.append("The scan configurations differ (scope, budgets, adapters or imports).")
    caveats += [
        f"The scan from {sc.created_at:%Y-%m-%d %H:%M} is {sc.status}, so its results may be partial."
        for sc in (base, other)
        if sc.status != "completed"
    ]
    return {"base": _scan_brief(base), "other": _scan_brief(other), "added": [eps[i] for i in added], "missing": [eps[i] for i in missing],
            "status_changed": [{**eps[i], "status_before": before[i], "status_after": after[i]} for i in differs],
            "counts": {"base": len(a), "other": len(b), "added": len(b - a), "missing": len(a - b), "status_changed": len(changed), "common": len(a & b)},
            "caveats": caveats,
            "note": "Missing means the later scan did not observe it. That is not proof the endpoint was removed."}  # fmt: skip


def timeline(s: Session, project: m.Project, limit: int = 30) -> list[dict[str, Any]]:
    """Per scan, newest first: how many endpoints it observed and which were new to the project.

    Only the listed scans' observations are read. What earlier scans contribute, which endpoints were already
    known and the status each last had, is worked out in the database, one row per endpoint.
    """
    sc, o = m.Scan, m.EndpointObservation
    order = select(sc.id).where(sc.project_id == project.id).order_by(sc.created_at.desc(), sc.id.desc())
    ids = list(s.scalars(order))
    shown, earlier = ids[:limit], ids[limit:]
    if not shown:
        return []
    scans = {x.id: x for x in s.scalars(select(sc).where(sc.id.in_(shown)))}
    checked = (o.source == "apisec-validator") & o.status_code.is_not(None)
    known: set[Any] = set()
    status: dict[Any, int] = {}
    if earlier:
        before = select(_raw(o.endpoint_id)).join(sc, sc.id == o.scan_id).where(sc.project_id == project.id, sc.id.not_in(shown))
        known = set(s.scalars(before.distinct()))
        newest_first = func.row_number().over(partition_by=o.endpoint_id, order_by=(sc.created_at.desc(), sc.id.desc(), o.observed_at.desc(), o.created_at.desc()))  # fmt: skip
        last = before.add_columns(o.status_code, newest_first.label("nth")).where(checked).subquery()
        status = {endpoint_id: code for endpoint_id, code, _ in s.execute(select(last).where(last.c.nth == 1))}
    first = _inventory_order(s, project)
    out: list[dict[str, Any]] = []
    for scan_id in reversed(shown):
        now, codes = _observed(s, scan_id)
        new = now - known
        changed = {i: (status[i], code) for i, code in codes.items() if status.get(i, code) != code}
        known |= now
        status |= codes
        out.append({"scan": _scan_brief(scans[scan_id]), "observed": len(now), "known_total": len(known), "new_count": len(new),
                    "new": first(new, SAMPLE), "status_changed": [(i, *changed[i]) for i in first(changed, SAMPLE)], "status_changed_count": len(changed)})  # fmt: skip
    eps = _briefs(s, {i for item in out for i in [*item["new"], *(c[0] for c in item["status_changed"])]})
    for item in out:
        item["new"] = [eps[i] for i in item["new"]]
        item["status_changed"] = [{**eps[i], "status_before": a, "status_after": b} for i, a, b in item["status_changed"]]
    return out[::-1]


def endpoint_history(s: Session, endpoint: m.Endpoint) -> list[dict[str, Any]]:
    """One row per scan that observed the endpoint, oldest first."""
    o = m.EndpointObservation
    ids = [i for i in s.scalars(select(o.scan_id).where(o.endpoint_id == endpoint.id).distinct()) if i]
    scans = s.scalars(select(m.Scan).where(m.Scan.id.in_(ids)).order_by(m.Scan.created_at)).all() if ids else []
    rows = s.execute(
        select(o.scan_id, o.source, o.status_code).where(o.endpoint_id == endpoint.id).order_by(o.observed_at, o.created_at)
    ).all()
    out: list[dict[str, Any]] = []
    previous = None
    for sc in scans:
        mine = [(src, st) for sid, src, st in rows if sid == sc.id]
        status = next((st for src, st in reversed(mine) if src == "apisec-validator" and st is not None), None)
        out.append({"scan": _scan_brief(sc), "sources": sorted({src for src, _ in mine}), "observations": len(mine), "status": status,
                    "status_changed": bool(status and previous and status != previous)})  # fmt: skip
        previous = status or previous
    return out


# ---- specification drift -----------------------------------------------------------------
def _shape(path: str) -> str:
    return _PLACEHOLDER.sub("{}", normalize_placeholders(path)).rstrip("/") or "/"


def spec_drift(s: Session, project: m.Project, artifact: m.ScanArtifact) -> dict[str, Any]:
    """Compare the inventory with one imported OpenAPI document. Placeholder names are ignored."""
    if artifact.project_id != project.id or artifact.kind != "import:openapi":
        raise NotFound("OpenAPI import not found")
    target = s.scalar(select(m.Target.base_url).where(m.Target.project_id == project.id).order_by(m.Target.created_at).limit(1))
    # The same base a scan would use for this import, so both sides of the comparison line up.
    result = import_openapi(get_store().get(artifact.object_key), target.rstrip("/") if target else None)
    spec: dict[tuple[str, int, str, str], Any] = {}
    unusable = 0
    for ev in result.events:
        try:
            parts = urlsplit(ev.url or "")
            port = parts.port
        except ValueError:  # the document's own server address, such as a port that does not exist
            unusable += 1
            continue
        path = ev.path_template or parts.path
        spec[
            (
                (parts.hostname or "").lower(),
                port or (80 if parts.scheme == "http" else 443),
                (ev.method or "GET").upper(),
                _shape(path),
            )
        ] = (ev, path)
    warnings = [
        *result.warnings,
        *([f"{unusable} operation(s) left out: the server address in the document is not valid"] if unusable else []),
    ]
    hosts = {k[:2] for k in spec}
    inventory = {(e.host, e.port, e.method, _shape(e.path_template)): e for e in all_endpoints(s, project) if (e.host, e.port) in hosts}
    found = parameters_of(s, project, sources=True)

    def independent(e: m.Endpoint) -> list[str]:
        return [x for x in e.sources if x != "openapi"]

    undocumented = [{**brief(e), "sources": e.sources} for k, e in inventory.items() if k not in spec and independent(e)]
    unobserved, auth, params, matched = [], [], [], 0
    for key, (ev, path) in spec.items():
        e = inventory.get(key)
        if e is None or not independent(e):
            unobserved.append(
                {"method": key[2], "host": key[0], "path_template": path, "endpoint_id": str(e.id) if e else None, "spec_ref": ev.spec_ref}
            )
            continue
        matched += 1
        cls = auth_class(e)
        required = declared_auth(ev.auth)
        if required and cls in ("declared_but_open", "open"):
            auth.append(
                {**brief(e), "detail": "The specification requires authentication, but a request without credentials got a 2xx response."}
            )
        elif not required and cls == "observed_required":
            auth.append(
                {**brief(e), "detail": "The specification does not require authentication, but a request without credentials was refused."}
            )
        declared = {(p.name.lower(), p.location.value) for p in ev.parameters}
        extra = sorted({f"{name} ({location})" for name, location, sources in found.get(e.id, ()) if location in ("query", "body")
                        and (name.lower(), location) not in declared and set(sources) - {"openapi"}})  # fmt: skip
        if extra:
            params.append({**brief(e), "parameters": extra[:50]})
    return {"import": {"id": str(artifact.id), "name": artifact.name, "created_at": artifact.created_at}, "hosts": sorted(h if p in (80, 443) else f"{h}:{p}" for h, p in hosts),
            "counts": {"spec_operations": len(spec), "matched": matched, "undocumented": len(undocumented), "unobserved": len(unobserved),
                       "auth_mismatch": len(auth), "extra_parameters": len(params)},
            "undocumented": undocumented[:LIST_LIMIT], "unobserved": unobserved[:LIST_LIMIT], "auth_mismatch": auth[:LIST_LIMIT],
            "extra_parameters": params[:LIST_LIMIT], "warnings": warnings,
            "note": "Undocumented means discovery saw it and this document does not list it. Unobserved means only the document mentions it; "
                    "state-changing operations are never probed, so they usually appear here."}  # fmt: skip


# ---- OWASP reference map -----------------------------------------------------------------
_URLISH = re.compile(r"(?:^|[_-])(?:url|uri|callback|webhook|redirect|link|endpoint|host|domain)(?:$|[_-])|(?:Url|Uri|URL|URI)$", re.I)
_LIMITS = re.compile(r"^(?:limit|page|page_?size|per_?page|size|count|offset|first|last|top|max_?results)$", re.I)
_LOGIN = re.compile(r"/(?:auth|login|signin|token|oauth2?|session|sessions|password|mfa|otp|refresh)(?:/|$)", re.I)
_ADMIN = re.compile(r"/(?:admin|internal|manage|management|staff|root|superuser|console)(?:/|$)", re.I)
_FLOW = re.compile(
    r"/(?:checkout|orders?|payments?|purchases?|bookings?|reservations?|transfers?|signup|register|invites?|coupons?|vouchers?)(?:/|$)",
    re.I,
)


_RULES: dict[str, tuple[str, Callable[[m.Endpoint, Params], bool]]] = {
    "API1:2023": ("the path takes an object identifier", lambda e, _: bool(_PLACEHOLDER.search(e.path_template))),
    "API2:2023": ("the path looks like sign-in, token or session handling", lambda e, _: bool(_LOGIN.search(e.path_template))),
    "API3:2023": ("the operation accepts named body properties", lambda e, ps: any(location == "body" for _, location, _ in ps)),
    "API4:2023": ("a parameter controls result size, or files are uploaded",
                  lambda e, ps: any(_named(_LIMITS, n) for n, _, _ in ps) or any("multipart" in t for t in e.request_content_types)),
    "API5:2023": ("the operation changes state or the path looks administrative",
                  lambda e, _: e.method in STATE_CHANGING_METHODS or e.method == "DELETE" or bool(_ADMIN.search(e.path_template))),
    "API6:2023": ("the path looks like a business flow such as ordering or sign-up", lambda e, _: bool(_FLOW.search(e.path_template))),
    "API7:2023": ("a parameter name suggests it takes a URL or host", lambda e, ps: any(_named(_URLISH, n) for n, _, _ in ps)),
    "API8:2023": ("the endpoint answered a request, so its configuration can be reviewed",
                  lambda e, _: e.validation_state in (ValidationState.LIVE.value, ValidationState.AUTH_REQUIRED.value)),
    "API9:2023": ("it is marked deprecated, or its resource exists in several API versions", lambda e, _: e.deprecated),
}  # fmt: skip
OWASP_NOTE = (
    "Which parts of the inventory each category would concern, from names and structure alone, and how much research is stored for it. "
    "No category has been tested, and a match is not a sign of a weakness."
)


def owasp_matrix(s: Session, project: m.Project, sample: int = 25, *, rows: list[m.Endpoint] | None = None,
                 params: dict[uuid.UUID, Params] | None = None) -> dict[str, Any]:  # fmt: skip
    """`rows` and `params`: the inventory, from a caller that has already loaded it."""
    rows = all_endpoints(s, project) if rows is None else rows
    by_resource: dict[tuple[str, str], set[str]] = defaultdict(set)
    resources = [(e.host, resource_of(e.path_template)) for e in rows]
    for e, resource in zip(rows, resources, strict=True):
        by_resource[resource].update(versions_of(e.path_template))
    params = parameters_of(s, project) if params is None else params
    research = Counter[str]()
    for (cats,) in s.execute(select(m.VulnerabilityKnowledge.owasp)):
        research.update(cats or [])
    matches: dict[str, list[m.Endpoint]] = {key: [] for key in _RULES}
    for e, resource in zip(rows, resources, strict=True):
        named = params.get(e.id, [])
        for key, (_, applies) in _RULES.items():
            if applies(e, named) or (key == "API9:2023" and len(by_resource[resource]) > 1):
                matches[key].append(e)
    out = []
    for code, title in OWASP_TITLES.items():
        key = str(code.value)
        rule = _RULES.get(key)
        hits = matches.get(key)
        out.append({"category": key, "title": title, "basis": rule[0] if rule else "", "endpoints": len(hits) if hits is not None else None,
                    "sample": [brief(e) for e in (hits or [])[:sample]], "research_entries": research[key], "tested": False,
                    "why_unknown": "" if rule else "an inventory does not show which third-party APIs the service itself consumes"})  # fmt: skip
    return {"categories": out, "endpoints_total": len(rows), "security_testing": security_testing_status(), "note": OWASP_NOTE}


def inventory_facets(s: Session, project: m.Project) -> dict[str, dict[str, int]]:
    """Counts for the inventory filters."""
    out: dict[str, dict[str, int]] = {}
    for name, col in (("classification", m.Endpoint.source_classification), ("validation", m.Endpoint.validation_state),
                      ("method", m.Endpoint.method), ("host", m.Endpoint.host), ("api_type", m.Endpoint.api_type)):  # fmt: skip
        rows = s.execute(select(col, func.count()).where(m.Endpoint.project_id == project.id).group_by(col)).all()
        out[name] = {str(k): int(v) for k, v in rows}
    e = m.Endpoint
    out["source"] = dict(
        Counter(x for sources in s.scalars(select(e.sources).where(e.project_id == project.id)) for x in sources).most_common()
    )
    out["auth"] = dict(Counter(auth_class(row) for row in auth_rows(s, project)).most_common())
    return out
