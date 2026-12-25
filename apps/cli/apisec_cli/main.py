"""APIsec command line. Every command calls the same application services as the REST API.

Exit codes (stable, for CI):
  0 success            2 usage / validation error     3 not found
  4 scope, authorisation or policy refusal            5 scan failed
  6 scan cancelled     10 findings at or above --fail-on were reported
"""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from pathlib import Path
from typing import Any

import typer

from apisec.application import services as svc
from apisec.domain.errors import (
    ApisecError,
    AuthorizationNotAcknowledged,
    NotFound,
    PolicyViolation,
    ScopeViolation,
    ValidationFailed,
)
from apisec.infrastructure.db.session import create_all, session_scope

EXIT_OK, EXIT_USAGE, EXIT_NOT_FOUND, EXIT_POLICY, EXIT_FAILED, EXIT_CANCELLED = 0, 2, 3, 4, 5, 6

app = typer.Typer(help="APIsec - API reconnaissance and security testing for systems you are authorised to test.",
                  no_args_is_help=True, add_completion=False)  # fmt: skip
project_app = typer.Typer(help="Projects", no_args_is_help=True)
target_app = typer.Typer(help="Targets", no_args_is_help=True)
scope_app = typer.Typer(help="Scope rules and preview", no_args_is_help=True)
scan_app = typer.Typer(help="Plan, run, inspect and cancel scans", no_args_is_help=True)
endpoint_app = typer.Typer(help="Endpoint inventory", no_args_is_help=True)
tools_app = typer.Typer(help="Adapter and external tool status", no_args_is_help=True)
auth_app = typer.Typer(help="Synthetic test identities", no_args_is_help=True)
config_app = typer.Typer(help="Configuration files", no_args_is_help=True)
admin_app = typer.Typer(help="Installation administration", no_args_is_help=True)
report_app = typer.Typer(help="Reports", no_args_is_help=True)
research_app = typer.Typer(help="Public vulnerability research (reference material; never executed)", no_args_is_help=True)
ai_app = typer.Typer(help="AI providers and tasks (output is a suggestion, never a finding)", no_args_is_help=True)
for name, sub in (("project", project_app), ("target", target_app), ("scope", scope_app), ("scan", scan_app),
                  ("endpoint", endpoint_app), ("tools", tools_app), ("auth", auth_app), ("config", config_app),
                  ("admin", admin_app), ("report", report_app), ("research", research_app), ("ai", ai_app)):  # fmt: skip
    app.add_typer(sub, name=name)

_state = {"json": False}


@app.callback()
def _main(json_out: bool = typer.Option(False, "--json", help="Machine-readable output")) -> None:
    _state["json"] = json_out
    create_all() if _is_sqlite() else None


def _is_sqlite() -> bool:
    from apisec.config.settings import get_settings

    return get_settings().is_sqlite


def out(data: Any, text: str | None = None) -> None:
    if _state["json"] or text is None:
        typer.echo(json.dumps(data, indent=2, default=str))
    else:
        typer.echo(text)


def fail(exc: ApisecError) -> None:
    code = EXIT_FAILED
    if isinstance(exc, NotFound):
        code = EXIT_NOT_FOUND
    elif isinstance(exc, (ScopeViolation, PolicyViolation, AuthorizationNotAcknowledged)):
        code = EXIT_POLICY
    elif isinstance(exc, ValidationFailed) or exc.http_status in (409, 422):
        code = EXIT_USAGE
    if _state["json"]:
        typer.echo(json.dumps({"error": exc.to_dict()}, default=str), err=True)
    else:
        typer.echo(f"error [{exc.code}]: {exc.message}", err=True)
        for e in exc.details.get("errors", []):
            typer.echo(f"  {e['path']}: {e['error']}", err=True)
    raise typer.Exit(code)


def guarded(fn):  # type: ignore[no-untyped-def]
    import functools

    @functools.wraps(fn)
    def wrapper(*a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except ApisecError as exc:
            fail(exc)

    return wrapper


# ---- project -----------------------------------------------------------------------------
@project_app.command("create")
@guarded
def project_create(name: str, slug: str = typer.Option(..., help="short id, e.g. shop-api")) -> None:
    with session_scope() as s:
        p = svc.create_project(s, name, slug)
        out({"id": str(p.id), "slug": p.slug}, f"created project {p.slug} ({p.id})")


@project_app.command("list")
@guarded
def project_list() -> None:
    from sqlalchemy import select

    from apisec.infrastructure.db import models as m

    with session_scope() as s:
        rows = [{"slug": p.slug, "name": p.name, "authorized": p.authorization_acknowledged, **svc.project_counts(s, p)}
                for p in s.scalars(select(m.Project).order_by(m.Project.slug))]  # fmt: skip
    out(rows, "\n".join(f"{r['slug']:24} authorised={r['authorized']!s:5} targets={r['targets']} endpoints={r['endpoints']} scans={r['scans']}"
                        for r in rows) or "no projects")  # fmt: skip


@project_app.command("authorize")
@guarded
def project_authorize(project: str, statement: str = typer.Option(..., help="who authorised testing, for what, until when"),
                      by: str = typer.Option("cli", help="your name or e-mail")) -> None:  # fmt: skip
    """Record that you hold authorisation to test this project's scope. Required before any scan."""
    with session_scope() as s:
        svc.acknowledge_authorization(s, svc.get_project(s, project), by, statement)
    out({"authorized": True}, "authorisation recorded")


# ---- targets, scope, identities -----------------------------------------------------------
@target_app.command("add")
@guarded
def target_add(project: str, base_url: str, name: str = typer.Option("", help="label")) -> None:
    with session_scope() as s:
        t = svc.add_target(s, svc.get_project(s, project), name or base_url, base_url)
        out({"id": str(t.id), "base_url": t.base_url}, f"added target {t.base_url}")


@scope_app.command("add")
@guarded
def scope_add(project: str, pattern: str, kind: str = typer.Option("domain", help="domain|wildcard|cidr|url_prefix"),
              exclude: bool = typer.Option(False, "--exclude", help="exclusion (overrides inclusions)"),
              port: list[int] = typer.Option([], help="allowed port (repeatable); default 80 and 443"),
              any_port: bool = False) -> None:  # fmt: skip
    with session_scope() as s:
        r = svc.add_scope_rule(s, svc.get_project(s, project), "exclude" if exclude else "include", kind, pattern, port, any_port)
        out({"id": str(r.id), "action": r.action, "kind": r.kind, "pattern": r.pattern}, f"{r.action} {r.kind} {r.pattern}")


@scope_app.command("allow-private")
@guarded
def scope_allow_private(project: str, cidr: str) -> None:
    """Explicitly permit a private/loopback lab range (blocked by default)."""
    import ipaddress

    try:
        net = str(ipaddress.ip_network(cidr, strict=False))
    except ValueError as exc:
        raise ValidationFailed(f"invalid CIDR {cidr!r}") from exc
    with session_scope() as s:
        p = svc.get_project(s, project)
        p.allow_private_cidrs = sorted({*p.allow_private_cidrs, net})
        svc.audit(s, "cli", "scope.allow_private", p.id, "project", p.id, cidr=net)
    out({"allow_private_cidrs": net}, f"private range {net} is now permitted for this project")


@scope_app.command("preview")
@guarded
def scope_preview(project: str, url: list[str] = typer.Option([], help="extra URL to evaluate (repeatable)")) -> None:
    """Show exactly what a scan would be allowed to contact. Sends nothing."""
    with session_scope() as s:
        pv = svc.scope_preview(s, svc.get_project(s, project), url)
    lines = [f"authorisation acknowledged: {pv['authorization_acknowledged']}", "include:"]
    lines += [
        f"  + {r['kind']:10} {r['pattern']} ports={'any' if r['any_port'] else r['ports'] or pv['default_ports']}" for r in pv["include"]
    ] or ["  (none)"]
    lines += ["exclude:"] + ([f"  - {r['kind']:10} {r['pattern']}" for r in pv["exclude"]] or ["  (none)"])
    lines += [f"private ranges permitted: {pv['allow_private_cidrs'] or 'none'}", f"always blocked: {pv['always_blocked']}", "evaluated:"]
    lines += [
        f"  {'ALLOW' if t['allowed'] else 'BLOCK'}  {t['url']}  ({t['reason']}{' ' + t['detail'] if t['detail'] and not t['allowed'] else ''})"
        for t in pv["targets"]
    ]
    lines.append("ready to scan: " + ("yes" if pv["ready"] else "NO"))
    out(pv, "\n".join(lines))


@auth_app.command("add")
@guarded
def auth_add(project: str, name: str, secret_env: str = typer.Option(..., help="environment variable holding the credential"),
             role: str = "user", kind: str = "bearer", header_name: str = "Authorization", privileged: bool = False) -> None:  # fmt: skip
    """Register a synthetic identity (user_a, user_b, admin_test). Only the variable name is stored."""
    with session_scope() as s:
        a = svc.add_auth_context(s, svc.get_project(s, project), name, f"env:{secret_env}", role=role, kind=kind,
                                 header_name=header_name, privileged=privileged)  # fmt: skip
        out({"id": str(a.id), "name": a.name, "secret_ref": a.secret_ref}, f"added identity {a.name} ({a.secret_ref})")


# ---- config ------------------------------------------------------------------------------
@config_app.command("validate")
@guarded
def config_validate(path: Path) -> None:
    from apisec.config.schema import load_config

    cfg = load_config(path)
    out(
        {"valid": True, "project": cfg.project.slug, "profile": cfg.profile},
        f"{path}: valid (project {cfg.project.slug}, profile {cfg.profile})",
    )


@config_app.command("apply")
@guarded
def config_apply(path: Path) -> None:
    """Create or update a project, its scope, targets and identities from a config file."""
    from apisec.config.schema import load_config

    cfg = load_config(path)
    with session_scope() as s:
        p = svc.apply_config(s, cfg)
        out({"project": p.slug, "id": str(p.id)}, f"applied {path} to project {p.slug}")


# ---- scans -------------------------------------------------------------------------------
def _imports(s: Any, project: Any, specs: list[str]) -> list[dict[str, Any]]:
    out_ = []
    for spec in specs:
        parts = spec.split("=", 1)
        if len(parts) != 2:
            raise ValidationFailed("--import expects TYPE=PATH[@BASE_URL], e.g. openapi=spec.yaml@https://api.example.com")
        kind, rest = parts
        path, _, base = rest.partition("@")
        p = Path(path)
        if not p.is_file():
            raise ValidationFailed(f"import file {p} not found")
        r = svc.store_import(s, project, kind, p.read_bytes(), p.name, base or None)
        out_.append({k: r[k] for k in ("type", "object_key", "base_url", "name")})
    return out_


def _budgets(pairs: list[str]) -> dict[str, Any]:
    out_: dict[str, Any] = {}
    for pair in pairs:
        k, sep, v = pair.partition("=")
        if not sep:
            raise ValidationFailed("--budget expects key=value, e.g. total_requests=500")
        try:
            out_[k] = json.loads(v)
        except ValueError:
            out_[k] = v
    return out_


@scan_app.command("plan")
@guarded
def scan_plan(project: str, profile: str = "standard", imp: list[str] = typer.Option([], "--import"),
              budget: list[str] = typer.Option([], help="limit override key=value"),
              enable: list[str] = typer.Option([], help="adapter to enable"), disable: list[str] = typer.Option([]),
              stage: list[str] = typer.Option([], help="custom profile: stage to run")) -> None:  # fmt: skip
    """Resolve and record the full scan configuration without sending anything."""
    with session_scope() as s:
        p = svc.get_project(s, project)
        scan = svc.plan_scan(s, p, profile, budgets=_budgets(budget), imports=_imports(s, p, imp), stages=stage or None,
                             adapters={"enabled": enable, "disabled": disable})  # fmt: skip
        cfg = scan.config.config
        data = {"scan_id": str(scan.id), "config_hash": scan.config.config_hash, "profile": scan.profile,
                "targets": cfg["targets"], "adapters": cfg["adapters"]["selected"], "limits": cfg["limits"],
                "not_running": scan.limitations}  # fmt: skip
    out(data, f"scan {data['scan_id']} planned\n  profile   {data['profile']}\n  config    sha256:{data['config_hash']}\n"
              f"  targets   {', '.join(data['targets']) or '-'}\n  adapters  {', '.join(data['adapters']) or '-'}\n"
              f"  budget    {data['limits']['total_requests']} requests, {data['limits']['per_host_rps']} rps/host\n"
              + "".join(f"  note      {n}\n" for n in data["not_running"]) + f"run it with: apisec scan run {data['scan_id']}")  # fmt: skip


@scan_app.command("run")
@guarded
def scan_run(scan_id: str, queue: bool = typer.Option(False, help="enqueue for a worker instead of running here")) -> None:
    from apisec.engine.worker import run_scan_now

    with session_scope() as s:
        scan = svc.get_scan(s, scan_id)
        if queue:
            svc.enqueue_scan(s, scan)
            out({"scan_id": scan_id, "status": "queued"}, f"scan {scan_id} queued")
            return
    status = run_scan_now(uuid.UUID(scan_id))
    with session_scope() as s:
        st = svc.scan_status(s, svc.get_scan(s, scan_id))
    out(st, _status_text(st))
    if status == "failed":
        raise typer.Exit(EXIT_FAILED)
    if status == "cancelled":
        raise typer.Exit(EXIT_CANCELLED)


def _status_text(st: dict[str, Any]) -> str:
    cov = st.get("coverage") or {}
    lines = [f"scan {st['id']}  {st['status']}  profile={st['profile']}  stage={st['stage'] or '-'}"]
    lines += [f"  {a['adapter']:16} {a['status']:12} events={a['events']:<5} {a['error'][:70]}" for a in st["adapters"]]
    if cov:
        b = cov["request_budget"]
        lines.append(
            f"  endpoints={cov['endpoints_total']} validated={cov['endpoints_validated']} assets={cov['assets_discovered']} requests={b['used']}/{b['limit']}"
        )
    lines += [f"  limitation: {x}" for x in st.get("limitations", [])[:20]]
    if st.get("error"):
        lines.append(f"  error: {st['error']}")
    return "\n".join(lines)


@scan_app.command("status")
@guarded
def scan_status(scan_id: str) -> None:
    with session_scope() as s:
        st = svc.scan_status(s, svc.get_scan(s, scan_id))
    out(st, _status_text(st))


@scan_app.command("cancel")
@guarded
def scan_cancel(scan_id: str) -> None:
    with session_scope() as s:
        svc.cancel_scan(s, svc.get_scan(s, scan_id))
    out({"scan_id": scan_id, "cancel_requested": True}, "cancellation requested")


# ---- inventory ---------------------------------------------------------------------------
@endpoint_app.command("list")
@guarded
def endpoint_list(project: str, classification: str = typer.Option(None), validation: str = typer.Option(None),
                  source: str = typer.Option(None), method: str = typer.Option(None), search: str = typer.Option(None),
                  limit: int = 200) -> None:  # fmt: skip
    with session_scope() as s:
        total, rows = svc.list_endpoints(s, svc.get_project(s, project), classification=classification, validation=validation,
                                         source=source, method=method, search=search, limit=limit)  # fmt: skip
        data = [svc.endpoint_dict(e) for e in rows]
    text = "\n".join(f"{e['method']:7} {e['canonical_url']:60} {e['classification']:20} {e['validation_state']:18} "
                     f"{e['confidence']:.2f} {','.join(e['sources'])}" for e in data)  # fmt: skip
    out({"total": total, "endpoints": data}, (text + f"\n{total} endpoint(s)") if data else "no endpoints")


@tools_app.command("list")
@guarded
def tools_list() -> None:
    from apisec.integrations.registry import get_registry

    rows = get_registry().manifests()
    out(rows, "\n".join(f"{r['name']:16} {r['kind']:9} {r['capabilities']['stage']:18} net={r['capabilities']['network']:11} "
                        f"scope={r['capabilities']['scope_enforcement']}" for r in rows))  # fmt: skip


@tools_app.command("verify")
@guarded
def tools_verify(strict: bool = typer.Option(False, help="exit non-zero if any adapter is unavailable")) -> None:
    """Detect installed tools and versions. Missing optional tools never break a scan."""
    from apisec.integrations.forbidden import FORBIDDEN_TOOLS
    from apisec.integrations.registry import get_registry

    rows = asyncio.run(get_registry().verify())
    text = "\n".join(f"{r['name']:16} {'ok' if r['available'] else 'missing':8} {r['version'] or '-':14} {r['reason']}" for r in rows)
    text += f"\nexcluded by policy (never used): {', '.join(sorted(FORBIDDEN_TOOLS))}"
    out(rows, text)
    if strict and not all(r["available"] for r in rows):
        raise typer.Exit(EXIT_FAILED)


@report_app.command("export")
@guarded
def report_export(scan_id: str, fmt: str = typer.Option("html", "--format", help="json|csv|html|sarif|pdf"),
                  output: Path = typer.Option(None, "--output", "-o", help="file to write (default: ./apisec-<scan>.<ext>)")) -> None:  # fmt: skip
    """Render a report for a scan. Every report states that security testing was not run."""
    from apisec.reporting.renderers import FORMATS

    with session_scope() as s:
        art = svc.generate_report(s, svc.get_scan(s, scan_id), fmt)
        data = svc.read_artifact(s, art, "cli")
        name, sha = art.name, art.sha256
    dest = output or Path(name)
    dest.write_bytes(data)
    out(
        {"path": str(dest), "format": fmt, "bytes": len(data), "sha256": sha, "content_type": FORMATS[fmt][0]},
        f"wrote {dest} ({len(data)} bytes, sha256 {sha[:16]}…)",
    )


@research_app.command("sources")
@guarded
def research_sources() -> None:
    from apisec.intelligence import service as research

    with session_scope() as s:
        rows = [research.source_dict(r) for r in research.ensure_sources(s)]
    out(
        rows,
        "\n".join(f"{r['key']:20} enabled={r['enabled']!s:5} license={r['license']:28} last_sync={r['last_sync_at'] or '-'}" for r in rows),
    )


@research_app.command("sync")
@guarded
def research_sync(source: str, limit: int = 50, acknowledge: bool = typer.Option(False, help="I am authorised to ingest this source"),
                  path: str = typer.Option("", help="local-export: JSON export file")) -> None:  # fmt: skip
    """Fetch research from one source. Nothing fetched is executed."""
    from apisec.intelligence import service as research

    with session_scope() as s:
        if acknowledge or path:
            research.configure_source(s, source, "cli", enabled=True, acknowledge=acknowledge, config={"path": path} if path else None)
        result = asyncio.run(research.sync_source(s, source, "cli", limit))
    out(
        result,
        f"{result['source']}: {result['status']} fetched={result['fetched']} created={result['created']} "
        f"updated={result['updated']} deduplicated={result['deduplicated']} {result['error']}".strip(),
    )
    if result["status"] != "completed":
        raise typer.Exit(EXIT_FAILED)


@research_app.command("search")
@guarded
def research_search(query: str = typer.Argument(""), cwe: str = "", owasp: str = "", severity: str = "", limit: int = 20) -> None:
    from apisec.intelligence import service as research

    with session_scope() as s:
        total, rows = research.search(s, query, cwe=cwe, owasp=owasp, severity=severity, limit=limit)
        data = [research.knowledge_dict(k) for k in rows]
    out(
        {"total": total, "items": data},
        "\n".join(f"{d['key']:22} {d['severity'] or '-':9} {','.join(d['owasp']) or '-':22} {d['title'][:70]}" for d in data)
        + f"\n{total} result(s)",
    )


@ai_app.command("tasks")
@guarded
def ai_tasks() -> None:
    from apisec.ai import service as ai

    rows = ai.task_catalogue()
    out(rows, "\n".join(f"{r['name']:26} {r['status']:12} {r['reason'] or r['description']}" for r in rows))


@ai_app.command("providers")
@guarded
def ai_providers() -> None:
    from apisec.ai import service as ai

    with session_scope() as s:
        rows = [ai.provider_dict(r) for r in ai.list_providers(s)]
    out(
        rows,
        "\n".join(f"{r['key']:20} {r['kind']:18} {r['model'] or '(default)':28} enabled={r['enabled']!s:5} priority={r['priority']:<5} "
                  f"key_env={r['key_env'] or '-'}{'' if r['key_present'] or not r['key_env'] else ' (NOT SET)'}" for r in rows)
        or "no providers configured",
    )  # fmt: skip


@ai_app.command("provider-set")
@guarded
def ai_provider_set(key: str, kind: str = typer.Option(..., help="openai_compatible or anthropic_compatible for any service with a base URL; or "
                                                                "anthropic | openrouter | gemini | mistral | deepseek | ollama | lmstudio | vllm"),
                    model: str = "",
                    base_url: str = typer.Option("", help="API root, e.g. https://gateway.example.com/v1 (required for the *_compatible kinds and vllm)"),
                    key_env: str = typer.Option("", help="NAME of the environment variable holding the API key"),
                    priority: int = 100, disabled: bool = False,
                    task: list[str] = typer.Option([], help="restrict to these tasks (default: all)"),
                    auth_header: str = typer.Option("", help="header that carries the key: authorization | x-api-key | api-key"),
                    header_env: list[str] = typer.Option([], help="extra gateway header as Header-Name=ENV_VARIABLE (repeatable)"),
                    structured_output: str = typer.Option("", help="how to ask for JSON: json_schema | json_object | prompt"),
                    price_in: float | None = typer.Option(None, help="USD per million input tokens for this model (from your provider's price list)"),
                    price_out: float | None = typer.Option(None, help="USD per million output tokens. Without both prices, cost is recorded as unknown")) -> None:  # fmt: skip
    """Create or replace a provider. API keys are referenced by environment variable name, never stored."""
    from apisec.ai import service as ai

    if (price_in is None) != (price_out is None):
        raise ValidationFailed("give both --price-in and --price-out, or neither (cost is then recorded as unknown)")
    config: dict[str, Any] = {k: v for k, v in (("price_in_per_mtok", price_in), ("price_out_per_mtok", price_out)) if v is not None}
    config |= {k: v for k, v in (("auth_header", auth_header), ("structured_output", structured_output)) if v}
    if any("=" not in h for h in header_env):
        raise ValidationFailed("--header-env takes Header-Name=ENV_VARIABLE")
    if header_env:
        config["headers_env"] = dict(h.split("=", 1) for h in header_env)
    with session_scope() as s:
        row = ai.provider_dict(ai.set_provider(s, "cli", key, kind=kind, model=model, base_url=base_url, key_env=key_env,
                                               enabled=not disabled, priority=priority, tasks=task, config=config))  # fmt: skip
    out(row, f"provider {row['key']} saved ({row['kind']}, model {row['model'] or 'default'})")


@ai_app.command("provider-remove")
@guarded
def ai_provider_remove(key: str) -> None:
    from apisec.ai import service as ai

    with session_scope() as s:
        ai.delete_provider(s, "cli", key)
    out({"removed": key}, f"provider {key} removed")


@ai_app.command("health")
@guarded
def ai_health(key: str) -> None:
    """Check that a provider is reachable and the credential works."""
    from apisec.ai import service as ai

    with session_scope() as s:
        result = asyncio.run(ai.provider_health(s, "cli", key))
    out(result, f"{key}: {'ok' if result['ok'] else 'FAILED ' + str(result.get('error', ''))}")
    if not result["ok"]:
        raise typer.Exit(EXIT_FAILED)


def _ai_done(result: dict[str, Any]) -> None:
    review = result["review"]
    lines = [f"{result['task']}: {result['status']}" + (f" via {result['provider']} ({result['model']})" if result["provider"] else "")]
    lines += [f"  attempt {a['provider']}: {a['status']} {a['error']}".rstrip() for a in result["attempts"]]
    if review:
        lines.append(f"suggestion {review['id']} stored for review (apisec ai decide {review['id']} --accept|--reject)")
    out(result, "\n".join(lines))
    if result["status"] != "completed":
        raise typer.Exit(EXIT_FAILED)


@ai_app.command("analyze-endpoints")
@guarded
def ai_analyze_endpoints(project: str) -> None:
    """Ask a model to group the endpoint inventory. Sends metadata only; the result is a suggestion."""
    from apisec.ai import service as ai

    with session_scope() as s:
        result = asyncio.run(ai.analyze_endpoints(s, svc.get_project(s, project), "cli"))
    _ai_done(result)


@ai_app.command("extract-research")
@guarded
def ai_extract_research(knowledge_id: str) -> None:
    """Ask a model to summarise one ingested advisory. The result is a suggestion."""
    from apisec.ai import service as ai
    from apisec.intelligence import service as research

    with session_scope() as s:
        result = asyncio.run(ai.extract_research(s, research.get_knowledge(s, knowledge_id), "cli"))
    _ai_done(result)


@ai_app.command("reviews")
@guarded
def ai_reviews(project: str = typer.Option("", help="project slug or id; omit for research suggestions")) -> None:
    from apisec.ai import service as ai

    with session_scope() as s:
        rows = [ai.review_dict(s, r) for r in ai.list_reviews(s, svc.get_project(s, project) if project else None)]
    out(rows, "\n".join(f"{r['id']} {r['task']:20} {r['status']:10} {r['provider']}" for r in rows) or "no suggestions")


@ai_app.command("decide")
@guarded
def ai_decide(review_id: str, accept: bool = typer.Option(..., "--accept/--reject"),
              project: str = typer.Option("", help="project slug or id for project suggestions")) -> None:  # fmt: skip
    from apisec.ai import service as ai

    with session_scope() as s:
        review = ai.get_review(s, review_id, svc.get_project(s, project) if project else None)
        row = ai.review_dict(s, ai.decide_review(s, review, "cli", accept))
    out(row, f"suggestion {row['id']} {row['status']}")


@ai_app.command("usage")
@guarded
def ai_usage(limit: int = 20) -> None:
    from apisec.ai import service as ai

    with session_scope() as s:
        data = ai.usage(s, limit)

    def cost(t: dict[str, Any]) -> str:
        if t["cost_usd"] is not None:
            return f"${t['cost_usd']}"
        return f"unknown ({t['calls_with_unknown_cost']} call(s) without a known cost; known part ${t['cost_known_part_usd']})"

    out(data, "\n".join(f"{t['provider']:20} {t['task']:22} {t['status']:15} calls={t['calls']:<4} in={t['input_tokens']:<8} "
                        f"out={t['output_tokens']:<8} cost={cost(t)}" for t in data["totals"]) or "no usage recorded")  # fmt: skip


@admin_app.command("reset-password")
@guarded
def admin_reset_password(email: str,
                         password_env: str = typer.Option("APISEC_NEW_USER_PASSWORD", help="environment variable holding the new password")) -> None:  # fmt: skip
    """Set a user's password and revoke all their sessions and API tokens. Read from an environment variable, never argv."""
    import os

    from sqlalchemy import select

    from apisec.application import access
    from apisec.infrastructure.db import models as m

    password = os.environ.get(password_env, "")
    if not password:
        raise ValidationFailed(f"set {password_env} to the new password")
    with session_scope() as s:
        user = s.scalar(select(m.User).where(m.User.email == email.strip().lower()))
        if user is None:
            raise NotFound("user not found")
        revoked = access.set_password(s, user, password, actor="cli")
    out({"email": email, "tokens_revoked": revoked}, f"password set for {email}; {revoked} session(s)/token(s) revoked")


@admin_app.command("create-user")
@guarded
def admin_create_user(email: str, superuser: bool = typer.Option(False, help="administrator over all projects"),
                      password_env: str = typer.Option("APISEC_NEW_USER_PASSWORD", help="environment variable holding the password")) -> None:  # fmt: skip
    """Create a dashboard/API account. The password is read from an environment variable, never argv."""
    import os

    from apisec.application import access

    password = os.environ.get(password_env, "")
    if not password:
        raise ValidationFailed(f"set {password_env} to the new user's password")
    with session_scope() as s:
        u = access.create_user(s, email, password, superuser=superuser)
        out({"id": str(u.id), "email": u.email, "superuser": u.is_superuser}, f"created user {u.email}")


@admin_app.command("gen-key")
def admin_gen_key() -> None:
    """Print a new value for APISEC_SECRET_KEY (encrypts stored credentials and evidence)."""
    from cryptography.fernet import Fernet

    typer.echo(Fernet.generate_key().decode())


@admin_app.command("migrate")
@guarded
def admin_migrate(revision: str = "head") -> None:
    """Apply database migrations (PostgreSQL). SQLite databases are created automatically."""
    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parents[3]
    ini = next((p for p in (Path("alembic.ini"), root / "alembic.ini") if p.is_file()), None)
    if ini is None:
        raise ValidationFailed("alembic.ini not found; run from the repository root")
    cfg = Config(str(ini))
    cfg.set_main_option("script_location", str(ini.parent / "migrations"))
    command.upgrade(cfg, revision)
    out({"migrated_to": revision}, f"database is at {revision}")


@admin_app.command("status")
@guarded
def admin_status() -> None:
    """Show which back-ends this installation is using and whether they respond."""
    from apisec.config.settings import get_settings
    from apisec.infrastructure.object_store import get_store
    from apisec.infrastructure.queue import get_queue
    from apisec.recon.process import ProcessLimits, cgroup_prefix, isolation_available, sandbox_mode
    from apisec.testing.status import SECURITY_TESTING_STATEMENT

    s = get_settings()
    data = {
        "database": s.database_url.split("://")[0], "queue": type(get_queue()).__name__, "queue_healthy": get_queue().healthy(),
        "object_store": type(get_store()).__name__, "object_store_healthy": get_store().healthy(),
        "tool_sandbox": sandbox_mode(), "tool_network_isolation": isolation_available(),
        "tool_cgroup_limits": bool(cgroup_prefix(ProcessLimits())), "security_testing": SECURITY_TESTING_STATEMENT,
    }  # fmt: skip
    out(data, "\n".join(f"{k:26} {v}" for k, v in data.items()))


@app.command("serve")
def serve() -> None:
    """Run the REST API and dashboard (APISEC_API_HOST / APISEC_API_PORT)."""
    from apisec_api.main import run

    run()


if __name__ == "__main__":
    app()
    sys.exit(0)
