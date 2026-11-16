#!/usr/bin/env python3
"""Live end-to-end verification with real processes and real back-ends.

Starts the API and a separate worker process against PostgreSQL, Redis and S3-compatible
storage, runs the whole reconnaissance workflow over HTTP against the bundled loopback lab,
then restarts both processes and checks that everything persisted.

Requires the three services (see docs/deployment.md) and these variables:
    APISEC_TEST_DATABASE_URL  APISEC_TEST_REDIS_URL  APISEC_TEST_S3_ENDPOINT
    [APISEC_TEST_S3_ACCESS_KEY  APISEC_TEST_S3_SECRET_KEY]

WARNING: it drops and recreates the `public` schema of that database and flushes that Redis DB.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT)]

import httpx  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402
from tests.conftest import Lab, free_port  # noqa: E402

ADMIN = {"email": "admin@lab.test", "password": "live-e2e-admin-password"}
STATEMENT = "Security testing: NOT IMPLEMENTED / NOT RUN."
results: list[tuple[str, bool, str]] = []


def step(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{' - ' + detail if detail else ''}", flush=True)
    if not ok:
        raise SystemExit(finish())


def finish() -> int:
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} steps passed")
    return 1 if failed else 0


class Stack:
    def __init__(self, env: dict[str, str], port: int) -> None:
        self.env, self.port, self.procs = env, port, []
        self.logs = Path(tempfile.mkdtemp(prefix="apisec-live-"))

    def start(self) -> None:
        for name in ("apisec-api", "apisec-worker"):
            log = open(self.logs / f"{name}.log", "ab")  # noqa: SIM115 - closed with the process
            self.procs.append(subprocess.Popen([str(ROOT / ".venv/bin" / name)], env=self.env, stdout=log, stderr=log, cwd=ROOT))  # noqa: S603
        for _ in range(100):
            try:
                if httpx.get(f"http://127.0.0.1:{self.port}/api/v1/health", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.2)
        raise RuntimeError(f"API did not start; see {self.logs}")

    def stop(self) -> None:
        for p in self.procs:
            p.send_signal(signal.SIGTERM)
        for p in self.procs:
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = []


def wait_scan(c: httpx.Client, base: str, scan_id: str, timeout: float = 120) -> dict:
    end = time.time() + timeout
    st: dict = {}
    while time.time() < end:
        st = c.get(f"{base}/scans/{scan_id}").json()
        if st["status"] in ("completed", "failed", "cancelled"):
            return st
        time.sleep(0.3)
    return st


def main() -> int:
    pg, redis_url, s3 = (os.environ.get(k, "") for k in ("APISEC_TEST_DATABASE_URL", "APISEC_TEST_REDIS_URL", "APISEC_TEST_S3_ENDPOINT"))
    if not (pg and redis_url and s3):
        print(__doc__)
        return 2
    port = free_port()
    data = tempfile.mkdtemp(prefix="apisec-live-data-")
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("APISEC_")},
        "APISEC_DATABASE_URL": pg, "APISEC_REDIS_URL": redis_url, "APISEC_OBJECT_STORE": "s3", "APISEC_S3_ENDPOINT": s3,
        "APISEC_S3_ACCESS_KEY": os.environ.get("APISEC_TEST_S3_ACCESS_KEY", "apisec"),
        "APISEC_S3_SECRET_KEY": os.environ.get("APISEC_TEST_S3_SECRET_KEY", "apisec-secret-key"),
        "APISEC_S3_BUCKET": "apisec-live", "APISEC_SECRET_KEY": Fernet.generate_key().decode(),
        "APISEC_DATA_DIR": data, "APISEC_API_PORT": str(port), "APISEC_EMBEDDED_WORKER": "off", "APISEC_LOG_LEVEL": "WARNING",
        "APISEC_BOOTSTRAP_ADMIN_EMAIL": ADMIN["email"], "APISEC_BOOTSTRAP_ADMIN_PASSWORD": ADMIN["password"],
        "APISEC_TOOL_LOCAL_DIR": "", "VIRTUAL_ENV": "",
    }  # fmt: skip
    os.environ.update({k: v for k, v in env.items() if k.startswith("APISEC_")})
    import redis as redis_lib
    from sqlalchemy import create_engine, text

    eng = create_engine(pg.replace("postgresql://", "postgresql+psycopg://"))
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    eng.dispose()
    redis_lib.Redis.from_url(redis_url).flushdb()
    mig = subprocess.run(
        [str(ROOT / ".venv/bin/apisec"), "admin", "migrate"], env=env, cwd=ROOT, capture_output=True, text=True, check=False
    )  # noqa: S603
    step(
        "1. infrastructure up and migrations applied (PostgreSQL)", mig.returncode == 0, mig.stderr.strip()[-200:] or "alembic upgrade head"
    )

    lab = Lab().start()
    stack = Stack(env, port)
    stack.start()
    url = f"http://127.0.0.1:{port}"
    try:
        health = httpx.get(f"{url}/api/v1/health").json()
        step("2. APIsec started (API process + separate worker process)", health["status"] == "ok", str(health["checks"]))
        html = httpx.get(f"{url}/")
        step(
            "   dashboard is served by the API", html.status_code == 200 and '<div id="root">' in html.text and "assets/index-" in html.text
        )
        c = httpx.Client(base_url=f"{url}/api/v1", timeout=30)
        step("   unauthenticated requests are refused", c.get("/projects").status_code == 401)
        c.headers["Authorization"] = "Bearer " + c.post("/auth/login", json=ADMIN).json()["token"]

        pid = c.post("/projects", json={"name": "Live lab", "slug": "live-lab"}).json()["id"]
        base = f"/projects/{pid}"
        step("3. project created", bool(pid))
        refused = c.post(f"{base}/scans", json={"profile": "standard"})
        step("   scan refused before authorisation and scope exist", refused.status_code == 412, refused.json()["error"]["code"])
        c.post(f"{base}/authorization", json={"statement": "Loopback lab owned by the verification script."})
        c.post(f"{base}/scope/rules", json={"kind": "cidr", "pattern": "127.0.0.1/32", "ports": [lab.port]})
        c.post(f"{base}/scope/rules", json={"action": "exclude", "kind": "url_prefix", "pattern": f"{lab.url}/api/v1/admin"})
        c.post(f"{base}/scope/private-ranges", json={"cidr": "127.0.0.1/32"})
        t = c.post(f"{base}/targets", json={"base_url": lab.url})
        step("4. target added", t.status_code == 201)
        pv = c.post(f"{base}/scope/preview", json={"urls": ["http://169.254.169.254/", f"{lab.url}/api/v1/admin/users"]}).json()
        step(
            "5. scope defined and previewed",
            pv["ready"] and [x["allowed"] for x in pv["targets"]] == [True, False, False],
            "target allowed; metadata address and excluded path blocked",
        )
        spec = (ROOT / "tests/fixtures/imports/petstore-3.1.yaml").read_bytes()
        imp = c.post(f"{base}/imports", data={"kind": "openapi"}, files={"file": ("spec.yaml", spec)}).json()
        step("   OpenAPI document imported", imp["events"] == 15, f"{imp['events']} observations; {len(imp['warnings'])} warning(s)")

        before = lab.state["requests"]
        scan = c.post(
            f"{base}/scans",
            json={
                "profile": "standard",
                "disable": ["crtsh"],
                "import_ids": [imp["artifact_id"]],
                "budgets": {"global_rps": 50, "per_host_rps": 20, "total_requests": 400},
                "start": True,
            },
        ).json()
        step("6. reconnaissance scan configured and queued (nothing sent yet)", scan["status"] == "queued" and before == 0)
        st = wait_scan(c, base, scan["id"])
        cov = st.get("coverage", {})
        step(
            "7. scan ran against the local lab via the Redis queue",
            st["status"] == "completed",
            f"{cov.get('endpoints_total')} endpoints, {cov.get('endpoints_validated')} validated, {st['stats'].get('requests_used')} requests; {st.get('error', '')}",
        )
        paths = lab.state["paths"]
        step(
            "   scope held: no excluded path, no state-changing method reached the lab",
            not any("/api/v1/admin" in p or p.startswith(("POST", "PUT", "PATCH", "DELETE")) for p in paths),
            f"{len(paths)} requests seen by the lab",
        )
        step("   budget respected", st["stats"]["requests_used"] <= 400 and len(paths) <= 400)

        eps = c.get(f"{base}/endpoints", params={"validation": "live", "limit": 100}).json()
        total = c.get(f"{base}/endpoints", params={"limit": 1}).json()["total"]
        step("8. discovered endpoints inspected", eps["total"] >= 3 and total > eps["total"], f"{total} total, {eps['total']} live")
        health_ep = c.get(f"{base}/endpoints", params={"search": "/api/v1/health"}).json()["items"][0]
        detail = c.get(f"{base}/endpoints/{health_ep['id']}").json()
        srcs = sorted({o["source"] for o in detail["observations"]})
        step(
            "9. discovery provenance inspected",
            {"apisec-crawler", "apisec-validator"} <= set(srcs) and all(o["source"] for o in detail["observations"]),
            f"{len(detail['observations'])} observations from {', '.join(srcs)}",
        )
        cv = c.get(f"{base}/scans/{scan['id']}/coverage").json()
        step(
            "10. coverage inspected",
            cv["coverage"]["endpoints_validated"] >= 3
            and cv["security_testing"]["run"] is False
            and cv["limitations"][0].startswith(STATEMENT),
            f"sources: {cv['coverage']['source_contribution']}",
        )
        sizes = {}
        report_ids = {}
        for fmt in ("json", "csv", "html", "sarif", "pdf"):
            rep = c.post(f"{base}/scans/{scan['id']}/reports", json={"format": fmt}).json()
            body = c.get(f"{base}/reports/{rep['id']}/download").content
            sizes[fmt], report_ids[fmt] = len(body), rep["id"]
            if fmt in ("json", "csv", "html", "sarif") and STATEMENT.encode() not in body:
                step(f"    {fmt} report carries the not-run statement", False)
        step("11. reports generated and downloaded from S3 storage (all five formats)", all(sizes.values()), str(sizes))
        js = httpx.get(f"{url}/" + html.text.split('src="/')[1].split('"')[0])
        step(
            "12. dashboard bundle loads and is wired to this API",
            js.status_code == 200 and "/api/v1" in js.text and "NOT IMPLEMENTED" not in html.text,
            f"{len(js.content)} bytes; the notice is rendered from GET /meta, not hard-coded HTML",
        )

        slow = c.post(
            f"{base}/scans",
            json={"profile": "standard", "disable": ["crtsh"], "budgets": {"global_rps": 2, "per_host_rps": 2}, "start": True},
        ).json()
        for _ in range(100):
            if c.get(f"{base}/scans/{slow['id']}").json()["status"] == "running":
                break
            time.sleep(0.1)
        c.post(f"{base}/scans/{slow['id']}/cancel")
        cs = wait_scan(c, base, slow["id"], 40)
        step("13. cancellation propagates across processes (API -> Redis -> worker)", cs["status"] == "cancelled", cs["status"])
        bad = c.post(f"{base}/scans", json={"profile": "standard", "budgets": {"total_requests": 10**9}})
        other = c.get(f"/projects/{uuid.uuid4()}/endpoints")
        step(
            "    errors are handled",
            bad.status_code == 422 and other.status_code == 404,
            f"oversized budget -> {bad.status_code}, unknown project -> {other.status_code}",
        )

        stack.stop()
        stack.start()
        c2 = httpx.Client(base_url=f"{url}/api/v1", timeout=30)
        old_token = c2.get("/projects", headers=dict(c.headers)).status_code
        c2.headers["Authorization"] = "Bearer " + c2.post("/auth/login", json=ADMIN).json()["token"]
        again = c2.get(f"{base}/endpoints", params={"limit": 1}).json()["total"]
        st2 = c2.get(f"{base}/scans/{scan['id']}").json()
        rep2 = c2.get(f"{base}/reports/{report_ids['html']}/download")
        audit = c2.get(f"{base}/audit", params={"limit": 200}).json()["total"]
        step(
            "14. services restarted; data persisted",
            again == total
            and st2["status"] == "completed"
            and st2["config_hash"] == st["config_hash"]
            and len(rep2.content) == sizes["html"]
            and old_token == 200,
            f"{again} endpoints, scan history intact, stored report still downloadable, {audit} audit events, existing session still valid",
        )
    finally:
        stack.stop()
        lab.stop()
    return finish()


if __name__ == "__main__":
    raise SystemExit(main())
