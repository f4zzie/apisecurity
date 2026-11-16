#!/usr/bin/env python3
"""Regenerate reference artifacts from the code so documentation cannot drift.

uv run python scripts/generate_docs.py          # write
uv run python scripts/generate_docs.py --check  # exit 1 if anything is out of date (CI)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "apps/api"), str(ROOT / "apps/cli")]


def cli_reference() -> str:
    from typer.main import get_command

    from apisec_cli.main import app

    root = get_command(app)
    out = [
        "# CLI reference",
        "",
        "Generated from the command definitions by `scripts/generate_docs.py`.",
        "",
        "Global option: `--json` (before the subcommand) for machine-readable output.",
        "",
        "Exit codes: `0` ok, `2` validation, `3` not found, `4` scope/authorisation/policy refusal, `5` scan failed, `6` scan cancelled.",
        "",
    ]

    def walk(cmd, path: list[str]) -> None:  # type: ignore[no-untyped-def]
        if hasattr(cmd, "commands"):
            for name in sorted(cmd.commands):
                walk(cmd.commands[name], [*path, name])
            return
        params = []
        for p in cmd.params:
            if p.param_type_name == "argument":
                params.append(f"`{p.name.upper()}`")
        opts = [p for p in cmd.params if p.param_type_name == "option" and p.name != "help"]
        out.append(f"### `apisec {' '.join(path)}` {' '.join(params)}".rstrip())
        out.append("")
        if cmd.help:
            out.append(cmd.help.strip().split("\n\n")[0].replace("\n", " "))
            out.append("")
        for o in opts:
            flag = ", ".join(o.opts)
            default = "" if o.default in (None, False, [], ()) or callable(o.default) else f" (default `{o.default}`)"
            out.append(f"- `{flag}` {o.help or ''}{default}".rstrip())
        if opts:
            out.append("")

    walk(root, [])
    return "\n".join(out).rstrip() + "\n"


def api_reference(spec: dict) -> str:
    out = [
        "# REST API reference",
        "",
        "Generated from the application's OpenAPI document (`docs/api/openapi.json`) by `scripts/generate_docs.py`.",
        "Interactive documentation is served at `/api/v1/docs`.",
        "",
        "**Security testing: NOT IMPLEMENTED / NOT RUN.** The `findings` resource is reserved and always empty.",
        "",
        "All routes except `GET /api/v1/health` and `POST /api/v1/auth/login` need `Authorization: Bearer <token>`.",
        'Errors: `{"error": {"code", "message", "details"}}`. Lists are paginated with `limit` and `offset`.',
        "",
        "| Method | Path | Summary |",
        "| --- | --- | --- |",
    ]
    for path in sorted(spec["paths"]):
        for method, op in sorted(spec["paths"][path].items()):
            summary = (op.get("description") or op.get("summary") or "").strip().split("\n")[0]
            out.append(f"| {method.upper()} | `{path}` | {summary} |")
    return "\n".join(out) + "\n"


def artifacts() -> dict[Path, str]:
    from apisec.config.profiles import PROFILES
    from apisec.testing.contracts import json_schemas
    from apisec_api.main import create_app

    files: dict[Path, str] = {}
    for prof in PROFILES.values():
        header = "# Generated from apisec.config.profiles by scripts/generate_docs.py. Do not edit.\n"
        files[ROOT / "configs/profiles" / f"{prof.name}.yaml"] = header + yaml.safe_dump(
            json.loads(json.dumps(prof.to_dict())), sort_keys=False
        )
    for name, schema in json_schemas().items():
        files[ROOT / "workers/contracts/testing" / f"{name}.schema.json"] = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    spec = create_app().openapi()
    files[ROOT / "docs/api/openapi.json"] = json.dumps(spec, indent=1, sort_keys=True) + "\n"
    files[ROOT / "docs/api/reference.md"] = api_reference(spec)
    files[ROOT / "docs/cli-reference.md"] = cli_reference()
    return files


def main() -> int:
    check = "--check" in sys.argv
    stale = []
    for path, content in artifacts().items():
        if path.is_file() and path.read_text() == content:
            continue
        stale.append(str(path.relative_to(ROOT)))
        if not check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    if check and stale:
        print("out of date (run scripts/generate_docs.py):\n  " + "\n  ".join(stale))
        return 1
    print("up to date" if not stale else "wrote " + ", ".join(stale))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
