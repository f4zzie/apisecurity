"""Optional, independent testing tools. Their results are imported as unvalidated candidates with
the tool's name as provenance; APIsec keeps ownership of policy, orchestration and findings."""

from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET  # noqa: S405 - parses files produced by tools we launched
from collections.abc import AsyncIterator, Iterable
from pathlib import Path

from apisec.domain.enums import ApiType, Classification
from apisec.domain.errors import AdapterUnavailable, ApisecError
from apisec.domain.events import DiscoveryEvent
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.infrastructure.net.broker import RequestBroker
from apisec.infrastructure.net.limits import Limits
from apisec.integrations._findings import external_finding
from apisec.recon.base import AdapterContext, Availability, Capabilities, ExternalToolAdapter, NativeAdapter
from apisec.recon.process import safe_arg
from apisec.recon.tools._util import rate

_ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "informational"}


def parse_zap_report(data: bytes, source: str = "zap") -> list[DiscoveryEvent]:
    """ZAP 'Traditional JSON Report'."""
    doc = json.loads(data)
    out: list[DiscoveryEvent] = []
    for site in doc.get("site") or [] if isinstance(doc, dict) else []:
        for alert in site.get("alerts") or []:
            instances = alert.get("instances") or [{}]
            for inst in instances[:20]:
                out.append(external_finding(
                    source, str(alert.get("name") or alert.get("alert") or "ZAP alert"),
                    severity=_ZAP_RISK.get(str(alert.get("riskcode")), "medium"), url=inst.get("uri"),
                    method=inst.get("method"), rule_id=f"zap-{alert.get('pluginid', '')}",
                    description=_strip(alert.get("desc")), remediation=_strip(alert.get("solution")),
                    cwe=f"CWE-{alert['cweid']}" if str(alert.get("cweid", "-1")) not in ("-1", "0", "") else "",
                    extra={"zap_confidence": alert.get("confidence"), "param": str(inst.get("param") or "")[:200]},
                ))  # fmt: skip
    return out


def _strip(html: object) -> str:
    import re

    return re.sub(r"<[^>]+>", "", str(html or "")).strip()


class ZapAdapter(NativeAdapter):
    """Reads alerts from an operator-run OWASP ZAP (API) or a ZAP JSON report file.

    APIsec never starts ZAP and never assumes its API is enabled: `api_url` and an API key
    reference must be configured. ZAP's own scanning is driven by the operator inside ZAP.
    """

    name = "zap"
    title = "OWASP ZAP (alerts import)"
    homepage = "https://www.zaproxy.org"
    capabilities = Capabilities(stage="security_testing", category="testing", network="none",
                                produces=("external_finding",), consumes="files", requires_explicit_enable=True)  # fmt: skip

    async def availability(self) -> Availability:
        return Availability(True, "import", "configured per scan (api_url or report_path)")

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        report = ctx.options.get("report_path")
        api_url = ctx.options.get("api_url")
        if report:
            path = Path(str(report))
            if not path.is_file() or path.stat().st_size > 100 * 1024 * 1024:
                raise AdapterUnavailable("ZAP report_path missing or larger than 100 MB", adapter=self.name)
            for ev in parse_zap_report(path.read_bytes(), self.name):
                yield ev
            return
        if not api_url:
            raise AdapterUnavailable("zap needs options.api_url (+ api_key_ref) or options.report_path", adapter=self.name)
        key_ref = str(ctx.options.get("api_key_ref", ""))
        if not key_ref.startswith("env:") or not os.environ.get(key_ref[4:]):
            raise AdapterUnavailable("zap api_key_ref must be env:VAR and the variable must be set", adapter=self.name)
        from urllib.parse import urlsplit

        parts = urlsplit(str(api_url))
        host, port = parts.hostname or "", parts.port or 8080
        cidrs = tuple(str(c) for c in ctx.options.get("allow_private_cidrs", ()))  # explicit, e.g. 127.0.0.1/32
        try:
            rule = make_rule("include", "domain", host, ports=[port])
        except ApisecError as exc:
            raise AdapterUnavailable(f"invalid zap api_url: {exc}", adapter=self.name) from exc
        policy = ScopePolicy(rules=(rule,), allow_private_cidrs=cidrs)
        async with RequestBroker(policy, Limits(total_requests=200, max_response_bytes=20 * 1024 * 1024), cancel=ctx.cancel) as zap:
            for target in ctx.targets:
                resp = await zap.get(f"{parts.scheme}://{parts.netloc}/JSON/core/view/alerts/",
                                     params={"baseurl": target, "start": "0", "count": "2000"},
                                     headers={"X-ZAP-API-Key": os.environ[key_ref[4:]]}, purpose="zap-api")  # fmt: skip
                if resp.status != 200:
                    ctx.notes.append(f"zap: API returned HTTP {resp.status}")
                    continue
                for a in resp.json().get("alerts", []):
                    url = a.get("url")
                    if isinstance(url, str) and ctx.in_scope(url):
                        yield external_finding(
                            self.name, str(a.get("alert") or a.get("name")), severity=str(a.get("risk", "medium")),
                            url=url, method=a.get("method"), rule_id=f"zap-{a.get('pluginId', '')}",
                            description=str(a.get("description", "")), remediation=str(a.get("solution", "")),
                            cwe=f"CWE-{a['cweid']}" if str(a.get("cweid", "-1")) not in ("-1", "0", "") else "",
                            extra={"zap_confidence": a.get("confidence"), "param": str(a.get("param") or "")[:200]},
                        )  # fmt: skip


def parse_junit(data: bytes, source: str) -> list[DiscoveryEvent]:
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        return []
    root = ET.fromstring(data)  # noqa: S314 - DTD/entities rejected above
    out = []
    for case in root.iter("testcase"):
        for kind in ("failure", "error"):
            node = case.find(kind)
            if node is None:
                continue
            name = case.get("name", "")
            method, _, path = name.partition(" ")
            out.append(external_finding(
                source, f"Schema conformance failure: {name}"[:300], severity="medium" if kind == "failure" else "low",
                method=method if method.isalpha() else None, rule_id=f"{source}-{kind}",
                description=((node.get("message") or "") + "\n" + (node.text or ""))[:3000], location=path,
                extra={"operation": name[:300]},
            ))  # fmt: skip
    return out


class SchemathesisAdapter(ExternalToolAdapter):
    """Schema-driven (property-based) API testing. Restricted to GET unless state-changing tests
    were explicitly enabled for the scan."""

    name = "schemathesis"
    title = "Schemathesis"
    homepage = "https://schemathesis.readthedocs.io"
    binary = "schemathesis"
    alt_binaries = ("st",)
    version_args = ("--version",)
    identity = "schemathesis"
    capabilities = Capabilities(stage="security_testing", category="testing", network="target", scope_enforcement="proxy",
                                produces=("external_finding",), consumes="files", requires_explicit_enable=True)  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        spec = ctx.options.get("spec_path")
        if not spec or not Path(str(spec)).is_file() or not ctx.targets:
            ctx.notes.append("schemathesis: options.spec_path (a local OpenAPI file) is required")
            return
        major = (self._avail.version if self._avail else "4").split(".")[0]
        examples = str(min(int(ctx.options.get("max_examples", 20)), 200))
        out = str(ctx.workdir / "schemathesis-junit.xml")
        if major == "3":
            argv = [
                binary,
                "run",
                str(spec),
                "--base-url",
                safe_arg(ctx.targets[0]),
                "--junit-xml",
                out,
                "--hypothesis-max-examples",
                examples,
                "--rate-limit",
                f"{rate(ctx)}/s",
                "--checks",
                "all",
            ]
            if ctx.proxy_url:
                argv += ["--request-proxy", ctx.proxy_url]
        else:
            argv = [binary, "run", str(spec), "--url", safe_arg(ctx.targets[0]), "--report", "junit",
                    "--report-junit-path", out, "--max-examples", examples, "--rate-limit", f"{rate(ctx)}/s",
                    "--checks", "all", "--no-color"]  # fmt: skip
            if ctx.proxy_url:
                argv += ["--proxy", ctx.proxy_url]
        if not ctx.limits.allow_state_changing:
            argv += ["--include-method", "GET"]
        yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        return ()

    def collect(self, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        out = ctx.workdir / "schemathesis-junit.xml"
        if out.is_file() and out.stat().st_size < 50 * 1024 * 1024:
            try:
                yield from parse_junit(out.read_bytes(), self.name)
            except ET.ParseError:
                ctx.notes.append("schemathesis: report was not valid XML")


class RestlerAdapter(ExternalToolAdapter):
    """Stateful REST sequence fuzzing. It creates resources by design, so it runs only when
    state-changing tests are enabled and the target is a controlled environment."""

    name = "restler"
    title = "RESTler"
    homepage = "https://github.com/microsoft/restler-fuzzer"
    binary = "restler"
    alt_binaries = ("Restler",)
    version_args = ("--version",)
    timeout = 1800.0
    capabilities = Capabilities(stage="security_testing", category="testing", network="target", scope_enforcement="preflight",
                                produces=("external_finding",), consumes="files", requires_explicit_enable=True)  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        if not ctx.limits.allow_state_changing:
            ctx.notes.append("restler: skipped - requires tests.allow_state_changing and controlled fixtures")
            return
        spec = ctx.options.get("spec_path")
        if not spec or not Path(str(spec)).is_file() or not ctx.targets:
            ctx.notes.append("restler: options.spec_path (a local OpenAPI file) is required")
            return
        from urllib.parse import urlsplit

        t = urlsplit(ctx.targets[0])
        port = t.port or (443 if t.scheme == "https" else 80)
        yield [binary, "compile", "--api_spec", str(spec)], None
        argv = [binary, "test", "--grammar_file", str(ctx.workdir / "Compile" / "grammar.py"),
                "--dictionary_file", str(ctx.workdir / "Compile" / "dict.json"),
                "--settings", str(ctx.workdir / "Compile" / "engine_settings.json"),
                "--target_ip", safe_arg(t.hostname or ""), "--target_port", str(port), "--no_results_analyzer"]  # fmt: skip
        if t.scheme != "https":
            argv.append("--no_ssl")
        yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        return ()

    def collect(self, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        for bugs in list(ctx.workdir.glob("Test/RestlerResults/**/bug_buckets/bug_buckets.txt"))[:5]:
            for line in bugs.read_text("utf-8", "replace").splitlines()[:2000]:
                line = line.strip()
                if ":" in line and line.split(":")[0].replace("_", "").isalnum() and line[-1:].isdigit():
                    bucket, _, count = line.rpartition(":")
                    yield external_finding(self.name, f"RESTler bug bucket: {bucket.strip()}", severity="medium",
                                           rule_id=f"restler-{bucket.strip()}", description=f"{count.strip()} occurrence(s)")  # fmt: skip


class GrpcurlAdapter(ExternalToolAdapter):
    """gRPC server reflection (list services and methods) where the operator authorised it."""

    name = "grpcurl"
    title = "grpcurl (server reflection)"
    homepage = "https://github.com/fullstorydev/grpcurl"
    binary = "grpcurl"
    version_args = ("-version",)
    timeout = 60.0
    capabilities = Capabilities(stage="active_discovery", network="target", scope_enforcement="preflight",
                                produces=("endpoint",), default_classification=Classification.SPEC_DEFINED,
                                requires_explicit_enable=True)  # fmt: skip

    def __init__(self) -> None:
        super().__init__()
        self._base = ""
        self._service = ""

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        from urllib.parse import urlsplit

        # The orchestrator resolves and policy-checks addresses for preflight tools and passes
        # them as options.pinned = {host: ip}; we dial the IP and keep the name as authority.
        pinned: dict[str, str] = ctx.options.get("pinned") or {}
        for target in ctx.targets[:5]:
            t = urlsplit(target)
            host, port = t.hostname or "", t.port or (443 if t.scheme == "https" else 80)
            ip = pinned.get(host)
            if not ip:
                ctx.notes.append(f"grpcurl: {host} has no pre-validated address; skipped")
                continue
            self._base = f"{t.scheme}://{t.netloc}"
            addr = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
            flags = ["-plaintext"] if t.scheme == "http" else ["-authority", safe_arg(host)]
            self._service = ""
            yield [binary, *flags, "-max-time", "20", addr, "list"], None
            for svc in list(ctx.options.get("_services", []))[:50]:
                self._service = svc
                yield [binary, *flags, "-max-time", "20", addr, "list", safe_arg(svc)], None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        name = line.strip()
        if not name or " " in name or not name.replace(".", "").replace("_", "").isalnum():
            return
        if not self._service:
            if not name.startswith("grpc.reflection."):
                ctx.options.setdefault("_services", []).append(name)
            return
        svc, _, method = name.rpartition(".")
        yield DiscoveryEvent(
            source=self.name, kind="endpoint", classification=Classification.SPEC_DEFINED,
            url=f"{self._base}/{svc}/{method}", method="POST", api_type=ApiType.GRPC,
            request_content_types=["application/grpc"], raw={"grpc_service": svc, "grpc_method": method, "reflection": True},
        )  # fmt: skip
