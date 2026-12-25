"""Runs one scan: stages in order, adapters inside stages, everything through one scope policy.

The runner is restartable. Stage status is checkpointed on the scan row, discovery is idempotent
(events are de-duplicated, endpoints are upserted), so re-running a scan that stopped half-way
resumes at the first stage that did not complete.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import shutil
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import CursorResult, or_, select, update

from apisec.application import services as svc
from apisec.config.profiles import ALWAYS, STAGE_ORDER, get_profile
from apisec.domain.coverage import CoverageInput, EndpointFacts, compute_coverage
from apisec.domain.enums import AdapterStatus, Classification, ScanStatus, StageStatus, ValidationState
from apisec.domain.errors import AdapterUnavailable, ApisecError, BudgetExceeded, ScanCancelled, ValidationFailed
from apisec.domain.events import utcnow
from apisec.domain.scope import ScopePolicy
from apisec.engine.pipeline import EndpointIngestor
from apisec.engine.validation import EndpointValidator
from apisec.infrastructure import crypto
from apisec.infrastructure import observability as obs
from apisec.infrastructure.db import models as m
from apisec.infrastructure.db.session import must_get, session_scope
from apisec.infrastructure.net.broker import AuthMaterial, RequestBroker
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits
from apisec.infrastructure.net.proxy import ScopeProxy
from apisec.infrastructure.queue import get_queue
from apisec.integrations.registry import get_registry
from apisec.recon.base import Adapter, AdapterContext, JsDocument, temp_workdir
from apisec.recon.importers import IMPORT_KINDS, import_document
from apisec.recon.process import ISOLATED_PROXY_URL, isolation_available
from apisec.testing.status import SECURITY_TESTING_LIMITATION

log = logging.getLogger("apisec.orchestrator")
ADAPTER_STAGES = ("passive_discovery", "active_discovery", "browser_discovery", "js_analysis")
MAX_JS_FILES = 100


def select_adapters(config: dict[str, Any], network_authorized: bool) -> tuple[list[str], list[str]]:
    """Resolve which adapters a scan may run. Returns (selected, human-readable skip reasons)."""
    reg = get_registry()
    profile = get_profile(config["profile"])
    acfg = config.get("adapters", {})
    enabled, disabled = list(acfg.get("enabled", [])), set(acfg.get("disabled", []))
    wanted = list(dict.fromkeys([*profile.adapters, *enabled]))
    selected, skipped = [], []
    for name in wanted:
        if name in disabled:
            continue
        if not reg.has(name):
            skipped.append(f"{name}: not a registered adapter")
            continue
        caps = reg.create(name).capabilities
        if caps.requires_explicit_enable and name not in enabled:
            skipped.append(f"{name}: needs to be listed in adapters.enabled")
        elif caps.network == "target" and not profile.contacts_target:
            skipped.append(f"{name}: the {profile.name} profile never contacts the target")
        elif caps.scope_enforcement == "preflight" and not acfg.get("allow_preflight_only"):
            skipped.append(f"{name}: its traffic cannot be routed through the scope proxy (adapters.allow_preflight_only)")
        elif caps.requires_network_authorization and not network_authorized:
            skipped.append(f"{name}: project has no separate network-scan authorisation")
        else:
            selected.append(name)
    return selected, skipped


def resolve_auth(session, project_id: uuid.UUID, names: list[str]) -> dict[str, AuthMaterial]:  # type: ignore[no-untyped-def]
    out: dict[str, AuthMaterial] = {}
    for row in session.scalars(select(m.AuthContext).where(m.AuthContext.project_id == project_id)):
        if names and row.name not in names:
            continue
        try:
            if row.secret_ref and row.secret_ref.startswith("env:"):  # again at use: the variable may have become a provider's since
                svc.check_project_env(session, row.secret_ref[4:])
            secret = crypto.resolve_secret(row.secret_ref, row.encrypted_secret)
        except ApisecError as exc:
            raise ValidationFailed(f"identity {row.name} cannot be used: {exc.message}") from None
        headers: dict[str, str]
        cookies: dict[str, str]
        if row.kind == "bearer":
            headers, cookies = {"Authorization": f"Bearer {secret}"}, {}
        elif row.kind == "basic":
            import base64

            headers, cookies = {"Authorization": "Basic " + base64.b64encode(secret.encode()).decode()}, {}
        elif row.kind == "cookie":
            headers, cookies = {}, dict(p.split("=", 1) for p in secret.split("; ") if "=" in p)
        else:
            headers, cookies = {row.header_name: secret}, {}
        out[row.name] = AuthMaterial(row.name, headers, cookies, row.role)
    return out


# A runner refreshes heartbeat_at every HEARTBEAT_INTERVAL from a thread (so a busy event loop
# cannot starve it). A running scan whose heartbeat is older than LEASE has lost its runner and may
# be claimed by another worker; a fresher one may not.
HEARTBEAT_INTERVAL = 20.0
LEASE = timedelta(seconds=120)
_CLAIMABLE = (ScanStatus.PLANNED.value, ScanStatus.QUEUED.value, ScanStatus.FAILED.value)
_LIVE = (ScanStatus.RUNNING.value, ScanStatus.CANCELLING.value)


class ScanBusy(ApisecError):
    """The scan is being run by another live worker."""

    code = "scan_busy"
    http_status = 409


def claim_scan(scan_id: uuid.UUID) -> bool:
    """Atomically take ownership of a scan. One conditional UPDATE, so two workers cannot both win.

    Terminal scans (completed, cancelled) are "claimed" so the runner can return their status.
    """
    now = utcnow()
    with session_scope() as s:
        scan = s.get(m.Scan, scan_id)
        if scan is None:
            raise ApisecError("scan not found")
        if scan.status in (ScanStatus.COMPLETED.value, ScanStatus.CANCELLED.value):
            return True
        res: CursorResult[Any] = s.execute(  # type: ignore[assignment]
            update(m.Scan)
            .where(m.Scan.id == scan_id,
                   or_(m.Scan.status.in_(_CLAIMABLE),
                       m.Scan.status.in_(_LIVE) & (m.Scan.heartbeat_at.is_(None) | (m.Scan.heartbeat_at < now - LEASE))))
            .values(status=ScanStatus.RUNNING.value, heartbeat_at=now)
            .execution_options(synchronize_session=False)
        )  # fmt: skip
        if res.rowcount == 1 and scan.status == ScanStatus.CANCELLING.value:
            # keep the cancellation visible: the runner will finish it as cancelled
            s.execute(update(m.Scan).where(m.Scan.id == scan_id).values(status=ScanStatus.CANCELLING.value)
                      .execution_options(synchronize_session=False))  # fmt: skip
        return bool(res.rowcount == 1)


class Heartbeat:
    def __init__(self, scan_id: uuid.UUID, interval: float | None = None) -> None:
        self.scan_id, self.interval = scan_id, interval if interval is not None else HEARTBEAT_INTERVAL
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name=f"heartbeat-{str(scan_id)[:8]}")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def beat(self) -> None:
        with session_scope() as s:
            s.execute(update(m.Scan).where(m.Scan.id == self.scan_id, m.Scan.status.in_(_LIVE)).values(heartbeat_at=utcnow())
                      .execution_options(synchronize_session=False))  # fmt: skip

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.beat()
            except Exception:  # noqa: BLE001 - a missed beat is retried; the lease tolerates several
                log.warning("heartbeat write failed", exc_info=True)


class ScanRunner:
    def __init__(self, scan_id: uuid.UUID) -> None:
        self.scan_id = scan_id
        self.limitations: list[str] = []
        self.adapter_status: dict[str, str] = {}

    # ---- small persistence helpers ----------------------------------------------------
    def _update(self, **fields: Any) -> None:
        with session_scope() as s:
            scan = must_get(s, m.Scan, self.scan_id)
            for k, v in fields.items():
                setattr(scan, k, v)
            scan.heartbeat_at = utcnow()

    def _stage(self, name: str, status: StageStatus) -> None:
        with session_scope() as s:
            scan = must_get(s, m.Scan, self.scan_id)
            scan.stages = {**scan.stages, name: status.value}
            scan.stage = name
            scan.heartbeat_at = utcnow()

    def _cancel_requested(self) -> bool:
        if get_queue().is_cancelled(str(self.scan_id)):
            return True
        with session_scope() as s:
            return bool(s.scalar(select(m.Scan.cancel_requested).where(m.Scan.id == self.scan_id)))

    # ---- entry point ------------------------------------------------------------------
    def run(self) -> str:
        return asyncio.run(self.arun())

    async def arun(self) -> str:
        if not claim_scan(self.scan_id):
            # Another live runner holds this scan (a duplicate or requeued job): leave it alone.
            raise ScanBusy(str(self.scan_id))
        heartbeat = Heartbeat(self.scan_id)
        heartbeat.start()
        try:
            return await self._arun()
        finally:
            heartbeat.stop()

    async def _arun(self) -> str:
        with session_scope() as s:
            scan = must_get(s, m.Scan, self.scan_id)
            if scan is None:
                raise ApisecError("scan not found")
            if ScanStatus(scan.status).terminal and scan.status != ScanStatus.FAILED.value:
                return scan.status
            project = must_get(s, m.Project, scan.project_id)
            self.project_id = project.id
            self.config: dict[str, Any] = dict(scan.config.config)
            self.done_stages = {k for k, v in scan.stages.items() if v in ("completed", "skipped")}
            network_ok = project.network_scan_authorized
            trace = scan.trace_id or obs.new_trace_id()
            scan.status, scan.trace_id = ScanStatus.RUNNING.value, trace
            scan.started_at = scan.started_at or utcnow()
            scan.error = ""
            try:
                self.auth = resolve_auth(s, project.id, self.config.get("auth_contexts", []))
            except ApisecError as exc:
                # Recorded, not raised: the worker would retry it, and going on would scan without the identity unnoticed.
                scan.status, scan.error, scan.finished_at = ScanStatus.FAILED.value, exc.message[:2000], utcnow()
                s.add(m.AuditEvent(project_id=scan.project_id, actor=scan.requested_by or "system", action="scan.failed",
                                   resource_type="scan", resource_id=str(scan.id), detail={"requests": 0}))  # fmt: skip
                obs.SCANS.labels(profile=scan.profile, status=scan.status).inc()
                return scan.status
            self.owned = {a.name: a.owned_objects for a in s.scalars(select(m.AuthContext).where(m.AuthContext.project_id == project.id))}
        obs.scan_id_var.set(str(self.scan_id))
        obs.trace_id_var.set(trace)
        self.policy = ScopePolicy.from_dict(self.config["scope"])
        self.limits = Limits.from_dict(self.config["limits"])
        self.budget = Budget(self.limits.total_requests)
        self.cancel = CancelToken(external=self._cancel_requested, poll_interval=1.0)
        self.profile = get_profile(self.config["profile"])
        self.adapters, skipped = select_adapters(self.config, network_ok)
        self.limitations.append(SECURITY_TESTING_LIMITATION)  # stated on every scan, whatever the profile
        self.limitations += [f"Adapter not run - {r}" for r in skipped]
        self.workdir = temp_workdir(f"scan-{str(self.scan_id)[:8]}")
        self.js_docs: list[JsDocument] = []
        stages = [st for st in STAGE_ORDER if st in ALWAYS or st in (self.config.get("stages") or self.profile.stages)]
        status = ScanStatus.COMPLETED
        error = ""
        deadline = time.monotonic() + self.limits.scan_timeout_seconds
        try:
            async with RequestBroker(self.policy, self.limits, budget=self.budget, cancel=self.cancel,
                                     verify_tls=self.config.get("verify_tls", True)) as broker:  # fmt: skip
                self.broker = broker
                reg = get_registry()
                proxied = [reg.create(a) for a in self.adapters if reg.create(a).capabilities.scope_enforcement in ("proxy", "proxy_env")]
                # Only start the proxy (and only report missing isolation) when a proxied tool can actually run.
                needs_proxy = False
                for adapter in proxied:
                    if (await adapter.availability()).available:
                        needs_proxy = True
                        break
                proxy = None
                if needs_proxy:
                    proxy = await ScopeProxy(self.policy, self.limits, self.budget, self.cancel).start(str(self.workdir / "proxy.sock"))
                    if not isolation_available():
                        self.limitations.append(
                            "External tools ran without network isolation (bubblewrap or apisec-goworker missing): "
                            "their traffic was pointed at the scope proxy but not confined to it."
                        )
                self.proxy = proxy
                try:
                    for stage in stages:
                        if stage in self.done_stages:
                            continue
                        self.cancel.raise_if_cancelled()
                        if time.monotonic() > deadline:
                            self.limitations.append(f"Scan time limit reached before stage {stage}.")
                            break
                        self._stage(stage, StageStatus.RUNNING)
                        with obs.span(f"stage:{stage}"):
                            result = await self._run_stage(stage)
                        self._stage(stage, result)
                finally:
                    if proxy is not None:
                        self.limitations += [f"Scope proxy refused {n} request(s) from external tools." for n in [len(proxy.blocked)] if n]
                        await proxy.stop()
        except ScanCancelled:
            status = ScanStatus.CANCELLED
        except BudgetExceeded:
            self.limitations.append("The request budget was exhausted; later stages did not run.")
            await self._coverage()
        except Exception as exc:  # noqa: BLE001 - the scan must end in a recorded state
            log.exception("scan failed")
            status, error = ScanStatus.FAILED, f"{type(exc).__name__}: {exc}"[:2000]
        finally:
            shutil.rmtree(self.workdir, ignore_errors=True)
        with session_scope() as s:
            scan = must_get(s, m.Scan, self.scan_id)
            if status is ScanStatus.CANCELLED:
                scan.stages = {**scan.stages, **{k: "cancelled" for k, v in scan.stages.items() if v == "running"}}
            scan.status, scan.error, scan.finished_at = status.value, error, utcnow()
            scan.limitations = list(dict.fromkeys([*scan.limitations, *self.limitations]))
            scan.stats = {**scan.stats, "requests_used": self.budget.used, "requests_blocked": self.budget.blocked,
                          "request_budget": self.budget.limit, "by_purpose": self.budget.by_purpose}  # fmt: skip
            s.add(m.AuditEvent(project_id=scan.project_id, actor=scan.requested_by or "system", action=f"scan.{status.value}",
                               resource_type="scan", resource_id=str(scan.id), detail={"requests": self.budget.used}))  # fmt: skip
        obs.SCANS.labels(profile=self.config["profile"], status=status.value).inc()
        return status.value

    # ---- stages -----------------------------------------------------------------------
    async def _run_stage(self, stage: str) -> StageStatus:
        if stage == "scope_validation":
            return self._scope_validation()
        if stage in ADAPTER_STAGES:
            if stage == "js_analysis":
                await self._collect_js()
            ran = False
            reg = get_registry()
            for name in self.adapters:
                if reg.create(name).capabilities.stage == stage:
                    await self._run_adapter(name, stage)
                    ran = True
            return StageStatus.COMPLETED if ran else StageStatus.SKIPPED
        if stage in ("spec_import", "proxy_import"):
            return self._imports(stage)
        if stage == "normalization":
            return StageStatus.COMPLETED  # endpoints are derived incrementally as events arrive
        if stage == "validation":
            with session_scope() as s:
                v = EndpointValidator(s, self.broker, self.project_id, self.scan_id, self.auth, self.owned)
                counts = await v.validate_all(revalidate=bool(self.config.get("revalidate", True)))
                self.limitations += v.notes
            self._update(stats={**self._stats(), "validation": counts})
            return StageStatus.COMPLETED
        if stage in ("test_planning", "security_testing", "triage"):
            return StageStatus.SKIPPED  # reserved for the future testing module; nothing executes
        if stage == "coverage":
            await self._coverage()
            return StageStatus.COMPLETED
        return StageStatus.SKIPPED

    def _stats(self) -> dict[str, Any]:
        with session_scope() as s:
            return dict(must_get(s, m.Scan, self.scan_id).stats)

    def _scope_validation(self) -> StageStatus:
        if not self.policy.includes:
            raise ApisecError("scope has no include rules; refusing to scan")
        for t in self.config.get("targets", []):
            d = self.policy.evaluate_url(t)
            if not d.allowed:
                raise ApisecError(f"target {t} is outside the scope ({d.reason})")
        return StageStatus.COMPLETED

    def _context(self, name: str) -> AdapterContext:
        from apisec.engine.validation import endpoint_url

        with session_scope() as s:
            eps = s.scalars(select(m.Endpoint).where(m.Endpoint.project_id == self.project_id).limit(5000)).all()
            urls = [endpoint_url(e) for e in eps]
            hosts = [a.host for a in s.scalars(select(m.Asset).where(m.Asset.project_id == self.project_id, m.Asset.in_scope))]
        domains = [r.pattern[2:] if r.kind.value == "wildcard" else r.pattern for r in self.policy.includes
                   if r.kind.value in ("domain", "wildcard")]  # fmt: skip
        options = dict(self.config.get("adapters", {}).get("options", {}).get(name, {}))
        options.setdefault("hosts", list(dict.fromkeys([*domains, *hosts])))
        wd = self.workdir / name
        wd.mkdir(parents=True, exist_ok=True)
        return AdapterContext(
            scan_id=str(self.scan_id), policy=self.policy, limits=self.limits, budget=self.budget, cancel=self.cancel,
            workdir=wd, targets=list(self.config.get("targets", [])), domains=list(dict.fromkeys(domains)), urls=urls,
            js_documents=self.js_docs, options=options, broker=self.broker,
            proxy_url=(ISOLATED_PROXY_URL if isolation_available() else self.proxy.url) if self.proxy else None,
            host_proxy_url=self.proxy.url if self.proxy else None,
            proxy_socket=Path(self.proxy.unix_path) if self.proxy and self.proxy.unix_path else None, auth=self.auth if self.profile.uses_auth_contexts else {},
            wordlist_dir=Path(self.config.get("wordlist_dir", "configs/wordlists")),
        )  # fmt: skip

    async def _run_adapter(self, name: str, stage: str) -> None:
        adapter: Adapter = get_registry().create(name)
        avail = await adapter.availability()
        started = utcnow()
        t0 = time.monotonic()
        with session_scope() as s:
            ex = m.AdapterExecution(scan_id=self.scan_id, adapter=name, stage=stage, status=AdapterStatus.RUNNING.value,
                                    tool_version=avail.version, started_at=started)  # fmt: skip
            s.add(ex)
            s.flush()
            ex_id = ex.id
        status, error, count = AdapterStatus.COMPLETED, "", 0
        ctx: AdapterContext | None = None
        if not avail.available:
            status, error = AdapterStatus.UNAVAILABLE, avail.reason
        else:
            ctx = self._context(name)
            try:
                with obs.span(f"adapter:{name}"), session_scope() as s:
                    ing = EndpointIngestor(s, self.project_id, self.scan_id, self.policy)
                    try:
                        async with asyncio.timeout(adapter.timeout):
                            async for ev in adapter.run(ctx):
                                if ing.record(ev, ex_id) is not None:
                                    count += 1
                    finally:
                        ing.finalize()  # keep whatever was observed before a failure
            except AdapterUnavailable as exc:
                status, error = AdapterStatus.UNAVAILABLE, exc.message
            except ScanCancelled:
                status = AdapterStatus.CANCELLED
            except TimeoutError as exc:
                status, error = AdapterStatus.TIMEOUT, str(exc) or f"exceeded {adapter.timeout:.0f}s"
            except BudgetExceeded:
                status, error = AdapterStatus.COMPLETED, "stopped: request budget exhausted"
            except Exception as exc:  # noqa: BLE001 - one adapter failing must not fail the scan
                log.exception("adapter %s failed", name)
                status, error = AdapterStatus.FAILED, f"{type(exc).__name__}: {exc}"[:1000]
        duration = time.monotonic() - t0
        last = getattr(adapter, "last_result", None)
        with session_scope() as s:
            ex = must_get(s, m.AdapterExecution, ex_id)
            ex.status, ex.error, ex.events_count = status.value, error, count
            ex.finished_at, ex.duration_ms = utcnow(), int(duration * 1000)
            if last is not None:
                ex.argv = [a if len(a) < 300 else a[:300] + "..." for a in last.argv]
                ex.exit_code = last.exit_code
                ex.detail = {"sandbox": last.sandbox, "output_truncated": last.output_truncated, **last.extra}
            if ctx is not None and ctx.notes:
                ex.detail = {**ex.detail, "notes": list(dict.fromkeys(ctx.notes))[:50]}
        self.adapter_status[name] = status.value
        obs.ADAPTER_SECONDS.labels(adapter=name, status=status.value).observe(duration)
        if status in (AdapterStatus.FAILED, AdapterStatus.TIMEOUT):
            obs.ADAPTER_FAILURES.labels(adapter=name, status=status.value).inc()
        if status is AdapterStatus.CANCELLED:
            raise ScanCancelled("cancelled")

    async def _collect_js(self) -> None:
        """Download in-scope JavaScript through the broker for the offline analysers."""
        with session_scope() as s:
            rows = s.scalars(select(m.DiscoveryEvent.url).where(
                m.DiscoveryEvent.scan_id == self.scan_id, m.DiscoveryEvent.url.like("%.js%"))).all()  # fmt: skip
        urls = list(
            dict.fromkeys(u for u in rows if u and u.split("?")[0].endswith((".js", ".mjs")) and self.policy.evaluate_url(u).allowed)
        )
        js_dir = self.workdir / "js"
        js_dir.mkdir(exist_ok=True)
        for url in urls[:MAX_JS_FILES]:
            try:
                resp = await self.broker.get(url, purpose="js-download", max_bytes=2 * 1024 * 1024)
            except (BudgetExceeded, ScanCancelled):
                raise
            except ApisecError:
                continue
            if resp.status == 200 and resp.body:
                sha = hashlib.sha256(resp.body).hexdigest()
                path = js_dir / f"{sha[:32]}.js"
                path.write_bytes(resp.body)
                self.js_docs.append(JsDocument(url=resp.url, path=path, sha256=sha))
        if len(urls) > MAX_JS_FILES:
            self.limitations.append(f"Only the first {MAX_JS_FILES} of {len(urls)} JavaScript files were analysed.")

    def _imports(self, stage: str) -> StageStatus:
        from apisec.infrastructure.object_store import get_store

        todo = [i for i in self.config.get("imports", []) if IMPORT_KINDS.get(i["type"]) == stage]
        for imp in todo:
            name = imp.get("name") or imp["type"]
            started = utcnow()
            status, error, count, meta = AdapterStatus.COMPLETED, "", 0, {}
            try:
                data = get_store().get(imp["object_key"])
                result = import_document(imp["type"], data, imp.get("base_url"), name)
                with session_scope() as s:
                    ex = m.AdapterExecution(scan_id=self.scan_id, adapter=name, stage=stage, status="running", started_at=started)
                    s.add(ex)
                    s.flush()
                    ing = EndpointIngestor(s, self.project_id, self.scan_id, self.policy)
                    count = sum(1 for ev in result.events if ing.record(ev, ex.id) is not None)
                    stats = ing.finalize()
                    meta = {**result.meta, "warnings": result.warnings, "out_of_scope": stats.out_of_scope}
                    ex.status, ex.events_count, ex.finished_at, ex.detail = "completed", count, utcnow(), meta
                self.limitations += [f"{name}: {w}" for w in result.warnings]
            except ApisecError as exc:
                status, error = AdapterStatus.FAILED, exc.message
                with session_scope() as s:
                    s.add(m.AdapterExecution(scan_id=self.scan_id, adapter=name, stage=stage, status=status.value,
                                             error=error, started_at=started, finished_at=utcnow()))  # fmt: skip
            self.adapter_status[name] = status.value
        return StageStatus.COMPLETED if todo else StageStatus.SKIPPED

    async def _coverage(self) -> None:
        with session_scope() as s:
            eps = s.scalars(select(m.Endpoint).where(m.Endpoint.project_id == self.project_id)).all()
            facts = [EndpointFacts(str(e.id), e.method, Classification(e.source_classification or e.classification),
                                   ValidationState(e.validation_state), frozenset(e.sources)) for e in eps]  # fmt: skip
            assets = len(s.scalars(select(m.Asset.id).where(m.Asset.project_id == self.project_id)).all())
            statuses = {
                x.adapter: x.status for x in s.scalars(select(m.AdapterExecution).where(m.AdapterExecution.scan_id == self.scan_id))
            }
            cov = compute_coverage(CoverageInput(
                assets=assets, endpoints=facts, adapter_status=statuses, configured_auth_contexts=sorted(self.auth),
                requests_used=self.budget.used, request_budget=self.budget.limit, limitations=list(self.limitations),
            ))  # fmt: skip
            must_get(s, m.Scan, self.scan_id).coverage = cov
