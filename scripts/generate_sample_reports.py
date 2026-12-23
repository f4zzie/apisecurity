#!/usr/bin/env python3
"""Generate the sample reports in docs/samples/ from a real scan of the bundled lab.

Starts tests/vulnerable-labs/minilab on loopback, runs the CLI workflow against it with a
throwaway SQLite database, and exports the scan as JSON, HTML, CSV and SARIF. Nothing leaves
the machine: the only target is 127.0.0.1 on a random port.

    uv run python scripts/generate_sample_reports.py [--out docs/samples]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "apps" / "cli"), str(ROOT / "apps" / "api"), str(ROOT)]

from cryptography.fernet import Fernet  # noqa: E402

FORMATS = ("json", "html", "csv", "sarif")
STATEMENT = "Loopback minilab started by generate_sample_reports.py; owned by this repository."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "samples")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="apisec-sample-") as tmp:
        os.environ.update(
            APISEC_DATABASE_URL=f"sqlite:///{tmp}/apisec.db",
            APISEC_DATA_DIR=f"{tmp}/var",
            APISEC_SECRET_KEY=Fernet.generate_key().decode(),
            APISEC_REDIS_URL="",
            APISEC_OBJECT_STORE="fs",
            APISEC_TOOL_LOCAL_DIR="",
        )
        from tests.conftest import Lab
        from typer.testing import CliRunner

        from apisec.config import settings as settings_mod
        from apisec.infrastructure import object_store, queue
        from apisec.infrastructure.db import session as db_session
        from apisec_cli.main import app

        settings_mod.reset_settings_cache()
        db_session.configure()
        db_session.create_all()
        object_store.set_store(None)
        queue.set_queue(queue.MemoryQueue())

        runner = CliRunner()

        def cli(*a: object) -> object:
            r = runner.invoke(app, ["--json", *map(str, a)])
            if r.exit_code != 0:
                raise SystemExit(f"apisec {' '.join(map(str, a))} failed ({r.exit_code}): {r.output}")
            try:
                return json.loads(r.stdout)
            except ValueError:
                return r.output

        lab = Lab().start()
        try:
            spec = ROOT / "tests" / "fixtures" / "imports" / "petstore-3.1.yaml"
            cli("project", "create", "Minilab sample", "--slug", "minilab")
            cli("project", "authorize", "minilab", "--statement", STATEMENT)
            cli("scope", "add", "minilab", "127.0.0.1", "--port", lab.port)
            cli("scope", "allow-private", "minilab", "127.0.0.1/32")
            cli("target", "add", "minilab", lab.url)
            plan = cli(
                "scan",
                "plan",
                "minilab",
                "--profile",
                "standard",
                "--disable",
                "crtsh",
                "--budget",
                "per_host_rps=300",
                "--budget",
                "global_rps=300",
                "--import",
                f"openapi={spec}@{lab.url}",
            )
            status = cli("scan", "run", plan["scan_id"])
            print(f"scan {plan['scan_id']}: {status['status']}, coverage {status['coverage']}")
            for fmt in FORMATS:
                dest = args.out / f"minilab-report.{fmt}"
                cli("report", "export", plan["scan_id"], "--format", fmt, "--output", dest)
                print(f"wrote {dest.relative_to(ROOT)}")
        finally:
            lab.stop()
            db_session.get_engine().dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
