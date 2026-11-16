"""The single catalogue of adapters. Nothing outside this registry can be scheduled by a scan."""

from __future__ import annotations

from typing import Any

from apisec.domain.errors import NotFound
from apisec.integrations.forbidden import assert_tool_allowed
from apisec.recon.base import Adapter


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, type[Adapter]] = {}

    def register(self, cls: type[Adapter]) -> type[Adapter]:
        assert_tool_allowed(cls.name)
        binary = getattr(cls, "binary", "")
        if binary:
            assert_tool_allowed(binary)
        if cls.name in self._adapters:
            raise ValueError(f"adapter {cls.name!r} registered twice")
        self._adapters[cls.name] = cls
        return cls

    def names(self) -> list[str]:
        return sorted(self._adapters)

    def has(self, name: str) -> bool:
        return name in self._adapters

    def create(self, name: str) -> Adapter:
        if name not in self._adapters:
            raise NotFound(f"unknown adapter {name!r}")
        return self._adapters[name]()

    def by_stage(self, stage: str) -> list[str]:
        return sorted(n for n, c in self._adapters.items() if c.capabilities.stage == stage)

    def manifests(self) -> list[dict[str, Any]]:
        return [self.create(n).manifest() for n in self.names()]

    async def verify(self, names: list[str] | None = None) -> list[dict[str, Any]]:
        out = []
        for n in names or self.names():
            adapter = self.create(n)
            avail = await adapter.availability()
            manifest = adapter.manifest()
            pinned = str(manifest.get("pinned_version") or "").lstrip("v")
            comparable = avail.available and avail.version not in ("", "unknown", "builtin")
            out.append({
                **manifest, **avail.to_dict(),
                # None = cannot tell (tool does not report a version); never guess a match
                "version_matches_pin": (avail.version == pinned or avail.version.startswith(pinned)) if pinned and comparable else None,
            })  # fmt: skip
        return out


# Deliberately NOT registered in this release (code is kept, nothing can schedule it):
#   zap, schemathesis, restler - third-party *testing* tools; security testing is deferred.
#   gitleaks, semgrep, trufflehog - source scanners whose output is findings, which have no
#   lifecycle until the testing/findings module exists.
DEFERRED_ADAPTERS = ("zap", "schemathesis", "restler", "gitleaks", "semgrep", "trufflehog")


def build_registry() -> AdapterRegistry:
    from apisec.integrations import external_testing, infra_tools
    from apisec.recon.native import browser, crawler, goworker, jsanalysis, passive
    from apisec.recon.tools import crawlers, fuzz, js, probes
    from apisec.recon.tools import passive as passive_tools

    reg = AdapterRegistry()
    for cls in (
        # passive
        passive.CertificateTransparencyAdapter, passive.DnsResolutionAdapter, passive_tools.GauAdapter,
        passive_tools.WaybackurlsAdapter, passive_tools.SubfinderAdapter, passive_tools.ParamSpiderAdapter,
        # active discovery
        crawler.NativeCrawler, goworker.GoCrawlerAdapter, goworker.GoProbeAdapter, crawlers.KatanaAdapter,
        crawlers.HakrawlerAdapter, crawlers.GoSpiderAdapter, probes.PdHttpxAdapter, browser.PlaywrightAdapter,
        fuzz.FfufAdapter, fuzz.FeroxbusterAdapter, fuzz.KiterunnerAdapter, fuzz.ArjunAdapter,
        # javascript
        jsanalysis.NativeJsAnalyzer, js.JsluiceAdapter, js.LinkFinderAdapter, js.XnLinkFinderAdapter,
        js.SecretFinderAdapter,
        external_testing.GrpcurlAdapter,
        # separately authorised infrastructure context
        infra_tools.NmapAdapter, infra_tools.MasscanAdapter, infra_tools.NaabuAdapter,
    ):  # fmt: skip
        reg.register(cls)
    return reg


_registry: AdapterRegistry | None = None


def get_registry() -> AdapterRegistry:
    global _registry
    if _registry is None:
        _registry = build_registry()
    return _registry
