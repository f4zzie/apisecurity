"""Adapters that delegate fast crawling and liveness probing to the Go worker over JSONL."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from apisec import CONTRACT_VERSION
from apisec.config.settings import get_settings
from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.errors import AdapterUnavailable
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.infrastructure.observability import trace_id_var
from apisec.recon.base import AdapterContext, Availability, Capabilities, NativeAdapter
from apisec.recon.process import ProcessLimits, ProcessResult, capture, find_binary, run_tool
from apisec.recon.tools._util import url_event

BINARY = "apisec-goworker"


def goworker_path() -> str | None:
    explicit = get_settings().go_worker_path
    if explicit:
        return explicit if Path(explicit).is_file() else None
    local = Path(__file__).resolve().parents[4] / "workers" / "go" / "bin" / BINARY
    return str(local) if local.is_file() else find_binary(BINARY)


def build_request(kind: str, ctx: AdapterContext, targets: list[str], max_requests: int) -> dict[str, Any]:
    lim = ctx.limits
    return {
        "contract_version": CONTRACT_VERSION,
        "job_id": f"{ctx.scan_id[:36]}:{kind}:{uuid.uuid4().hex[:8]}",
        "kind": kind,
        "trace_id": trace_id_var.get(),
        "scope": ctx.policy.to_dict(),
        "limits": {
            "rps": float(min(lim.per_host_rps, lim.global_rps)),
            "concurrency": min(lim.per_host_concurrency, lim.global_concurrency),
            "max_requests": max_requests,
            "max_response_bytes": min(lim.max_response_bytes, 1024 * 1024),
            "connect_timeout": lim.connect_timeout,
            "read_timeout": lim.read_timeout,
            "total_timeout": float(min(lim.scan_timeout_seconds, 900)),
            "crawl_depth": lim.crawl_depth,
            "max_pages": int(ctx.options.get("max_pages", 200)),
        },
        "targets": targets,
    }


class _GoWorkerAdapter(NativeAdapter):
    kind = ""
    timeout = 900.0

    async def availability(self) -> Availability:
        path = goworker_path()
        if not path:
            return Availability(False, reason=f"{BINARY} binary not built (run scripts/dev-setup.sh)")
        code, out = await capture([path, "version"])
        if code != 0 or f"contract {CONTRACT_VERSION.split('.')[0]}." not in out:
            return Availability(False, path=path, reason=f"incompatible worker: {out.strip()[:120]}")
        return Availability(True, out.split()[1] if len(out.split()) > 1 else "unknown", path)

    def targets_for(self, ctx: AdapterContext) -> list[str]:
        return list(ctx.targets)

    def convert(self, ev: dict[str, Any], ctx: AdapterContext) -> DiscoveryEvent | None:
        raise NotImplementedError

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        avail = await self.availability()
        if not avail.available:
            raise AdapterUnavailable(avail.reason, adapter=self.name)
        targets = self.targets_for(ctx)
        if not targets:
            return
        want = int(ctx.options.get("max_requests", 500 if self.kind == "crawl" else len(targets)))
        granted = ctx.budget.reserve(want, self.name)
        if granted == 0:
            ctx.notes.append(f"{self.name}: no request budget left")
            return
        request = build_request(self.kind, ctx, targets, granted)
        result = ProcessResult(argv=[])
        sent: int | None = None
        try:
            async for line in run_tool(
                [avail.path, "run"], workdir=ctx.workdir, limits=ProcessLimits(timeout=self.timeout),
                cancel=ctx.cancel, stdin_data=json.dumps(request).encode(), result=result,
            ):  # fmt: skip
                try:
                    ev = json.loads(line)
                except ValueError:
                    ctx.notes.append(f"{self.name}: non-JSON line from worker ignored")
                    continue
                if not isinstance(ev, dict) or str(ev.get("contract_version", "")).split(".")[0] != CONTRACT_VERSION.split(".")[0]:
                    ctx.notes.append(f"{self.name}: event with unexpected contract version ignored")
                    continue
                etype = ev.get("type")
                if etype == "summary":
                    sent = int(ev.get("requests_sent", granted))
                    ctx.budget.blocked += int(ev.get("blocked", 0))
                elif etype == "blocked":
                    ctx.notes.append(f"{self.name}: blocked {ev.get('reason')} {str(ev.get('url', ''))[:120]}")
                elif etype == "error":
                    ctx.notes.append(f"{self.name}: {str(ev.get('error', ''))[:160]}")
                else:
                    out = self.convert(ev, ctx)
                    if out is not None:
                        yield out
        finally:
            if sent is not None:
                ctx.budget.refund(max(granted - sent, 0), self.name)
        if result.timed_out:
            raise TimeoutError(f"{self.name} exceeded {self.timeout:.0f}s")
        if result.exit_code not in (0, None) and not result.cancelled:
            raise RuntimeError(f"{self.name} exited {result.exit_code}: {result.stderr_tail[-200:]}")


class GoCrawlerAdapter(_GoWorkerAdapter):
    name = "go-crawler"
    title = "APIsec Go crawler"
    kind = "crawl"
    capabilities = Capabilities(stage="active_discovery", network="target", scope_enforcement="broker")

    def convert(self, ev: dict[str, Any], ctx: AdapterContext) -> DiscoveryEvent | None:
        if ev.get("type") != "crawl_url" or not isinstance(ev.get("url"), str):
            return None
        loc = ParamLocation.QUERY if ev.get("method", "GET") == "GET" else ParamLocation.BODY
        params = [ParameterSpec(str(p), loc, source=self.name) for p in ev.get("params") or []]
        return url_event(
            self.name, ev["url"], Classification.OBSERVED, method=ev.get("method") or "GET",
            status=ev.get("status") or None, params=params,
            raw={"fetched": bool(ev.get("fetched")), "found_in": ev.get("found_in"), "link_kind": ev.get("link_kind"),
                 "depth": ev.get("depth", 0), "content_type": ev.get("content_type"), "remote_ip": ev.get("remote_ip")},
        )  # fmt: skip


class GoProbeAdapter(_GoWorkerAdapter):
    name = "go-probe"
    title = "APIsec Go HTTP prober"
    kind = "probe"
    capabilities = Capabilities(stage="active_discovery", network="target", scope_enforcement="broker",
                                produces=("url", "host"), consumes="urls")  # fmt: skip

    def targets_for(self, ctx: AdapterContext) -> list[str]:
        roots = dict.fromkeys(ctx.targets)
        for host in ctx.options.get("hosts") or []:
            for scheme in ("https", "http"):
                url = f"{scheme}://{host}/"
                if ctx.in_scope(url):
                    roots[url] = None
        return list(roots)[:5000]

    def convert(self, ev: dict[str, Any], ctx: AdapterContext) -> DiscoveryEvent | None:
        if ev.get("type") != "probe_result" or not isinstance(ev.get("url"), str):
            return None
        return url_event(
            self.name, ev["url"], Classification.OBSERVED, method="GET", status=ev.get("status") or None,
            raw={"fetched": True, "probe": True, "title": ev.get("title"), "server": ev.get("server"),
                 "content_type": ev.get("content_type"), "body_sha256": ev.get("body_sha256"),
                 "content_length": ev.get("content_length", 0), "remote_ip": ev.get("remote_ip"),
                 "location": ev.get("location")},
        )  # fmt: skip
