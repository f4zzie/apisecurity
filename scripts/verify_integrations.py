#!/usr/bin/env python3
"""Execute every registered adapter for real and record what happened.

Active adapters run against the bundled loopback lab (tests/vulnerable-labs/minilab) through the
scope proxy, network-isolated where the host supports it; grpcurl runs against
tests/vulnerable-labs/grpclab. Passive adapters query public datasets about `example.net` (an IANA
documentation domain whose archive history is small enough for the Wayback CDX API to answer);
nothing is sent to that host.

Writes docs/integrations/verification-matrix.json and .md. "verified" requires all of:
  - the real program ran and exited 0 (native adapters: no error);
  - APIsec parsed at least one event from its output;
  - the events match what the target really contains: a known lab route for active tools, the
    passive domain for passive tools, the lab's gRPC methods for grpcurl.
Correct events from a run that hit the time limit are "partial", not verified.

    uv run python scripts/verify_integrations.py                      # all adapters; rewrites the matrix
    uv run python scripts/verify_integrations.py crtsh kiterunner     # print only
    uv run python scripts/verify_integrations.py --update crtsh       # re-verify and merge into the matrix
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT)]

from tests.conftest import Lab  # noqa: E402

from apisec.domain.errors import AdapterUnavailable  # noqa: E402
from apisec.domain.scope import ScopePolicy, make_rule  # noqa: E402
from apisec.infrastructure.net.broker import RequestBroker  # noqa: E402
from apisec.infrastructure.net.limits import Budget, CancelToken, Limits  # noqa: E402
from apisec.infrastructure.net.proxy import ScopeProxy  # noqa: E402
from apisec.integrations.registry import DEFERRED_ADAPTERS, get_registry  # noqa: E402
from apisec.recon.base import AdapterContext, JsDocument  # noqa: E402
from apisec.recon.process import ISOLATED_PROXY_URL, isolation_available  # noqa: E402

PASSIVE_DOMAIN = "example.net"
NEEDS = {"playwright": "the playwright python package and a Chromium build (uv sync --extra browser; uv run playwright install chromium)"}
VERIFY_LIMIT = 150


def lab_routes(lab: Lab) -> list[re.Pattern[str]]:
    """Every path the minilab really serves, plus the references its script contains."""
    paths = [getattr(r, "path", "") for r in lab.module.create_app().routes]
    paths += ["/api/v1", "/api/v1/internal/metrics", "/graphql"]  # referenced from /static/app.js
    return [re.compile("^" + re.sub(r"\\{[^/]+?\\}", "[^/]+", re.escape(p)) + "/?$") for p in paths if p]


def check_events(name: str, caps, events: list, lab: Lab, grpc_port: int | None) -> str:
    """Empty string when the events are what this target really contains, else the reason they are not."""
    from urllib.parse import urlsplit

    if name == "grpcurl":
        methods = {(e.raw or {}).get("grpc_method") for e in events if (e.raw or {}).get("grpc_service") == "grpc.health.v1.Health"}
        return "" if {"Check", "Watch"} <= methods else f"expected grpc.health.v1.Health methods, got {sorted(m for m in methods if m)}"
    if caps.network == "third_party":
        hosts = [(urlsplit(e.url).hostname if e.url else e.host) or "" for e in events if e.url or e.host]
        bad = [h for h in hosts if h != PASSIVE_DOMAIN and not h.endswith("." + PASSIVE_DOMAIN)]
        return "" if hosts and not bad else f"{len(bad)} of {len(hosts)} events are not about {PASSIVE_DOMAIN}, e.g. {bad[:2]}"
    if "secret_indicator" in caps.produces:
        return "" if any(e.kind == "secret_indicator" for e in events) else "no secret indicator for the lab script's AWS key"
    if caps.stage == "infrastructure" or name in ("naabu", "nmap", "masscan"):
        return "" if any((e.host or "") == "127.0.0.1" for e in events) else "lab host not reported"
    routes = lab_routes(lab)
    lab_events = [e for e in events if e.url and urlsplit(e.url).hostname == "127.0.0.1" and urlsplit(e.url).port == lab.port]
    matched = [e for e in lab_events if any(r.match(urlsplit(e.url).path or "/") for r in routes)]
    return "" if matched else f"none of {len(events)} events is a route the lab serves"


async def run_one(name: str, lab: Lab, work: Path, grpc_port: int | None = None) -> dict:
    reg = get_registry()
    adapter = reg.create(name)
    caps = adapter.capabilities
    avail = await adapter.availability()
    row = {
        "adapter": name,
        "kind": adapter.manifest()["kind"],
        "stage": caps.stage,
        "network": caps.network,
        "scope_enforcement": caps.scope_enforcement,
        "installed": avail.available,
        "version": avail.version,
        "pinned_version": adapter.manifest()["pinned_version"],
        "status": "not_installed",
        "events": 0,
        "seconds": 0.0,
        "detail": avail.reason if not avail.available else "",
        "egress": "",
        "argv": [],
    }
    if not avail.available:
        return row
    passive = caps.network == "third_party"
    target_port = grpc_port if name == "grpcurl" and grpc_port else lab.port
    if passive:
        policy = ScopePolicy(
            rules=(make_rule("include", "domain", PASSIVE_DOMAIN), make_rule("include", "wildcard", "*." + PASSIVE_DOMAIN))
        )
    else:
        policy = ScopePolicy(
            rules=(make_rule("include", "cidr", "127.0.0.1/32", ports=[target_port]),), allow_private_cidrs=("127.0.0.1/32",)
        )
    limits = Limits(global_rps=100, per_host_rps=100, total_requests=3000, crawl_depth=2, read_timeout=10)
    budget, cancel = Budget(limits.total_requests), CancelToken()
    wd = work / name
    wd.mkdir(parents=True)
    lab.reset()
    async with RequestBroker(policy, limits, budget=budget, cancel=cancel) as broker:
        proxy = await ScopeProxy(policy, limits, budget, cancel).start(str(work / f"{name}.sock"))
        try:
            js_docs = []
            if caps.consumes == "js_files":
                resp = await broker.get(lab.url + "/static/app.js")
                path = wd / "js" / "app.js"
                path.parent.mkdir()
                path.write_bytes(resp.body)
                js_docs = [JsDocument(resp.url, path, hashlib.sha256(resp.body).hexdigest())]
            options = {
                "max_pages": 20,
                "resolved_ips": ["127.0.0.1"],
                "ports": str(lab.port),
                "pinned": {"127.0.0.1": "127.0.0.1"},
                "hosts": [PASSIVE_DOMAIN] if passive else [],
            }
            ctx = AdapterContext(
                scan_id="verify",
                policy=policy,
                limits=limits,
                budget=budget,
                cancel=cancel,
                workdir=wd,
                targets=[] if passive else [f"http://127.0.0.1:{target_port}/"],
                domains=[PASSIVE_DOMAIN] if passive else [],
                urls=[lab.url + "/api/v1/search", lab.url + "/api/v1/items"],
                js_documents=js_docs,
                options=options,
                broker=broker,
                proxy_url=ISOLATED_PROXY_URL if isolation_available() else proxy.url,
                host_proxy_url=proxy.url,
                proxy_socket=Path(proxy.unix_path),
                wordlist_dir=ROOT / "configs" / "wordlists",
            )
            start = time.monotonic()
            events = []
            timed_out = False
            try:
                async with asyncio.timeout(VERIFY_LIMIT):
                    async for ev in adapter.run(ctx):
                        events.append(ev)
                row["status"] = "executed_no_events"
            except AdapterUnavailable as exc:
                row["status"], row["detail"] = "not_installed", exc.message
            except TimeoutError:
                timed_out = True
                row["status"], row["detail"] = "timeout", f"stopped at the {VERIFY_LIMIT} s verification limit"
            except Exception as exc:  # noqa: BLE001 - recorded, not hidden
                row["status"], row["detail"] = "failed", f"{type(exc).__name__}: {exc}"[:300]
            row["seconds"] = round(time.monotonic() - start, 1)
            row["events"] = len(events)
            row["sample"] = sorted({(e.url or e.host or "")[:90] for e in events if e.url or e.host})[:3]
            last = getattr(adapter, "last_result", None)
            exit_ok = last is None or last.exit_code == 0
            if events and row["status"] in ("executed_no_events", "timeout"):
                problem = check_events(name, caps, events, lab, grpc_port)
                if problem:
                    row["status"], row["detail"] = "wrong_output", problem
                elif timed_out:
                    row["status"] = "partial"
                    row["detail"] = f"output parsed correctly, but the run did not finish within {VERIFY_LIMIT} s"
                elif not exit_ok:
                    row["status"], row["detail"] = "failed", f"exit code {last.exit_code} although events were parsed"
                else:
                    row["status"] = "verified"
            if last is not None:
                # Absolute paths become placeholders so the committed matrix never carries the
                # operator's home directory or working-tree location.
                home = str(Path.home())
                row["argv"] = [a.replace(str(work), "$WORK").replace(str(ROOT), "$ROOT").replace(home, "$HOME") for a in last.argv]
                row["egress"] = last.extra.get("egress", "")
                row["exit_code"] = last.exit_code
                if row["status"] == "executed_no_events":
                    row["detail"] = (
                        (row["detail"] or last.stderr_tail.strip().splitlines()[-1:] or [""])[0][:300]
                        if isinstance(row["detail"], str) and not row["detail"]
                        else row["detail"]
                    )
            if ctx.notes and not row["detail"]:
                row["detail"] = "; ".join(dict.fromkeys(ctx.notes))[:300]
            if row["status"] != "verified" and name in NEEDS:
                row["detail"] = f"needs {NEEDS[name]}. {row['detail']}".strip()
            row["target_requests_seen_by_lab"] = lab.state["requests"]
            row["proxy_allowed"], row["proxy_blocked"] = proxy.allowed_count, len(proxy.blocked)
        finally:
            await proxy.stop()
    return row


def markdown(doc: dict) -> str:
    out = [
        "# Integration verification matrix",
        "",
        f"Generated {doc['generated_at']} on {doc['host']} by `scripts/verify_integrations.py`. Do not edit by hand.",
        "",
        "| Status | Meaning |",
        "| --- | --- |",
        "| verified | the real program ran against a controlled target, exited 0, and APIsec parsed events that match what the target really contains |",
        "| partial | events were parsed and correct, but the run did not finish within the verification limit; **not verified** |",
        "| wrong_output | events were parsed but do not match the target; **not verified** |",
        "| executed_no_events | the program ran but produced nothing APIsec could parse here; **not verified** |",
        "| failed / timeout | the program exited non-zero, or produced nothing before the limit; **not verified** |",
        "| not_installed | the program is not present; flags and parser are **unverified** |",
        "| deferred | code exists but is not registered, so no scan can run it |",
        "",
        f"Network isolation for external tools on this host: **{'available' if doc['isolation_available'] else 'NOT available'}**.",
        "",
        "| Adapter | Kind | Stage | Scope enforcement | Egress | Pinned | Detected | Status | Events | Detail |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in doc["adapters"]:
        out.append(
            f"| {r['adapter']} | {r['kind']} | {r['stage']} | {r['scope_enforcement']} | {r.get('egress') or '-'} | "
            f"{str(r.get('pinned_version') or '-')[:14]} | {str(r['version'] or '-')[:14]} | **{r['status']}** | {r['events']} | "
            f"{str(r['detail']).replace('|', '/')[:140]}{' (re-verified ' + r['reverified_at'] + ')' if r.get('reverified_at') else ''} |"
        )
    for name in doc["deferred"]:
        out.append(
            f"| {name} | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |"
        )
    counts = {}
    for r in doc["adapters"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    out += ["", "Totals: " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) + f", deferred: {len(doc['deferred'])}", ""]
    return "\n".join(out)


def start_grpclab() -> tuple[subprocess.Popen[bytes] | None, int | None]:
    """The gRPC lab needs grpcio, which APIsec does not depend on; uv provides it in a throwaway environment."""
    if not shutil.which("uv"):
        return None, None
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(  # noqa: S603 - fixed argument list
        ["uv", "run", "--isolated", "--no-project", "-q", "--with", "grpcio", "--with", "grpcio-health-checking",
         "--with", "grpcio-reflection", "python", str(ROOT / "tests/vulnerable-labs/grpclab/server.py"), str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    assert proc.stdout is not None
    line = proc.stdout.readline()
    return (proc, port) if b"ready" in line else (None, None)


async def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--update"]
    update = "--update" in sys.argv[1:]
    wanted = args or get_registry().names()
    lab = Lab().start()
    grpc_proc, grpc_port = start_grpclab() if "grpcurl" in wanted else (None, None)
    work = Path(tempfile.mkdtemp(prefix="apisec-verify-"))
    rows = []
    try:
        for name in wanted:
            print(f"-> {name}", flush=True)
            row = await run_one(name, lab, work, grpc_port)
            print(f"   {row['status']} events={row['events']} {row['seconds']}s {row['detail'][:100]}", flush=True)
            rows.append(row)
    finally:
        lab.stop()
        if grpc_proc is not None:
            grpc_proc.terminate()
        shutil.rmtree(work, ignore_errors=True)
    doc = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": f"{platform.system()} {platform.machine()}",
        "isolation_available": isolation_available(),
        "adapters": rows,
        "deferred": list(DEFERRED_ADAPTERS),
    }
    out = ROOT / "docs" / "integrations"
    if update and args:
        previous = json.loads((out / "verification-matrix.json").read_text())
        fresh = {r["adapter"]: {**r, "reverified_at": doc["generated_at"]} for r in rows}
        doc = {**previous, "adapters": [fresh.get(r["adapter"], r) for r in previous["adapters"]]}
        doc["adapters"] += [r for name, r in fresh.items() if name not in {x["adapter"] for x in previous["adapters"]}]
    if update or not args:
        (out / "verification-matrix.json").write_text(json.dumps(doc, indent=1) + "\n")
        (out / "verification-matrix.md").write_text(markdown(doc))
        print(f"wrote {out}/verification-matrix.{{json,md}}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
