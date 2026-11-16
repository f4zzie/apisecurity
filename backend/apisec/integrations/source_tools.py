"""Scanners for operator-supplied, authorised source repositories. They read local paths only.

Paths come from scan configuration (never from target responses). Secret values reported by the
tools are never stored: only the rule, file and line survive.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from apisec.domain.events import DiscoveryEvent
from apisec.integrations._findings import external_finding
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.tools._util import loads

_SRC = Capabilities(stage="source_analysis", category="source", network="none", produces=("external_finding",),
                    consumes="files", requires_explicit_enable=True)  # fmt: skip


def repo_paths(ctx: AdapterContext) -> list[Path]:
    out = []
    for raw in ctx.options.get("paths") or []:
        p = Path(str(raw)).resolve()
        if p.is_dir() and not str(raw).startswith("-"):
            out.append(p)
        else:
            ctx.notes.append(f"source path {raw!r} is not a directory; skipped")
    return out[:10]


class GitleaksAdapter(ExternalToolAdapter):
    name = "gitleaks"
    title = "Gitleaks"
    homepage = "https://github.com/gitleaks/gitleaks"
    binary = "gitleaks"
    version_args = ("version",)
    capabilities = _SRC

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for i, repo in enumerate(repo_paths(ctx)):
            yield [binary, "detect", "--source", str(repo), "--report-format", "json", "--report-path",
                   str(ctx.workdir / f"gitleaks-{i}.json"), "--redact", "--no-banner", "--exit-code", "0"], None  # fmt: skip

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        return ()

    def collect(self, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        for report in sorted(ctx.workdir.glob("gitleaks-*.json")):
            try:
                rows = json.loads(report.read_text())
            except ValueError:
                continue
            for r in rows[:5000] if isinstance(rows, list) else []:
                yield external_finding(
                    self.name, f"Secret in source: {r.get('Description') or r.get('RuleID')}", severity="high",
                    rule_id=str(r.get("RuleID", "")), location=f"{r.get('File')}:{r.get('StartLine')}",
                    description="A credential pattern was found in the repository history or working tree.",
                    remediation="Rotate the credential, remove it from history, and load it from a secret manager.",
                    cwe="CWE-798", extra={"commit": str(r.get("Commit", ""))[:40]},
                )  # fmt: skip
            report.unlink(missing_ok=True)


class TrufflehogAdapter(ExternalToolAdapter):
    name = "trufflehog"
    title = "TruffleHog"
    homepage = "https://github.com/trufflesecurity/trufflehog"
    binary = "trufflehog"
    version_args = ("--version",)
    capabilities = _SRC

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for repo in repo_paths(ctx):
            # --no-verification: verification would send candidate secrets to third-party services.
            yield [binary, "filesystem", str(repo), "--json", "--no-update", "--no-verification"], None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        if "DetectorName" not in d:
            return
        fs = ((d.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
        yield external_finding(
            self.name, f"Secret in source: {d.get('DetectorName')}", severity="high",
            rule_id=f"trufflehog-{d.get('DetectorName')}", location=f"{fs.get('file')}:{fs.get('line')}",
            description="A credential pattern was found in a source file (not verified against the provider).",
            remediation="Rotate the credential and load it from a secret manager.", cwe="CWE-798",
        )  # fmt: skip


class SemgrepAdapter(ExternalToolAdapter):
    name = "semgrep"
    title = "Semgrep"
    homepage = "https://semgrep.dev"
    binary = "semgrep"
    version_args = ("--version",)
    timeout = 1200.0
    capabilities = _SRC

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        config = ctx.options.get("config")
        if not config or not Path(str(config)).exists():
            ctx.notes.append("semgrep: options.config must point to a local rules file or directory")
            return
        for repo in repo_paths(ctx):
            yield [binary, "scan", "--json", "--quiet", "--metrics", "off", "--disable-version-check",
                   "--config", str(Path(str(config)).resolve()), str(repo)], None  # fmt: skip

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        if not line.startswith("{"):
            return
        for r in (loads(line).get("results") or [])[:5000]:
            extra = r.get("extra") or {}
            meta = extra.get("metadata") or {}
            cwe = meta.get("cwe")
            cwe = cwe[0] if isinstance(cwe, list) and cwe else cwe
            yield external_finding(
                self.name, f"Static analysis: {r.get('check_id')}", severity=str(extra.get("severity", "medium")),
                rule_id=str(r.get("check_id", "")), location=f"{r.get('path')}:{(r.get('start') or {}).get('line')}",
                description=str(extra.get("message", "")), cwe=str(cwe or "").split(":")[0],
            )  # fmt: skip
