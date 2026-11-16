"""Scan profiles. A profile selects stages, adapters and limits. `test_risk_levels` is reserved
for the future security-testing module and has no effect: no tests exist. `comprehensive` widens discovery; it never means unlimited fuzzing: every profile keeps a
finite request budget and rate limits."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from apisec.domain.enums import RiskLevel, ScanProfile

STAGE_ORDER = (
    "scope_validation", "passive_discovery", "spec_import", "proxy_import", "active_discovery",
    "browser_discovery", "js_analysis", "normalization", "validation", "test_planning", "security_testing",
    "triage", "coverage", "reporting",
)  # fmt: skip
ALWAYS = ("scope_validation", "spec_import", "proxy_import", "normalization", "coverage", "reporting")

_PASSIVE = ("crtsh", "dns", "gau", "waybackurls", "subfinder", "paramspider")
_CRAWL = ("apisec-crawler", "go-crawler", "go-probe", "katana", "hakrawler", "gospider", "httpx")
# xnlinkfinder is registered but left out: it produced no output for local script files in
# verification (docs/integrations/verification-matrix.md), so it must be enabled explicitly.
_JS = ("apisec-js", "jsluice", "linkfinder", "secretfinder")
_GUESS = ("ffuf", "feroxbuster", "arjun")


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    stages: tuple[str, ...]
    adapters: tuple[str, ...]
    limits: dict[str, Any] = field(default_factory=dict)
    test_risk_levels: tuple[str, ...] = ()
    requires_auth_contexts: bool = False
    uses_auth_contexts: bool = False
    contacts_target: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "description": self.description,
            "stages": [s for s in STAGE_ORDER if s in self.stages or s in ALWAYS],
            "adapters": list(self.adapters), "limits": dict(self.limits),
            "test_risk_levels": list(self.test_risk_levels), "requires_auth_contexts": self.requires_auth_contexts,
            "uses_auth_contexts": self.uses_auth_contexts, "contacts_target": self.contacts_target,
        }  # fmt: skip


PROFILES: dict[str, Profile] = {
    ScanProfile.PASSIVE: Profile(
        "passive",
        "Historical and operator-supplied sources only. Sends nothing to the target.",
        stages=("passive_discovery",),
        adapters=_PASSIVE,
        limits={"total_requests": 0},
        contacts_target=False,
    ),
    ScanProfile.STANDARD: Profile(
        "standard",
        "Passive sources plus liveness probing, normal crawling and endpoint validation.",
        stages=("passive_discovery", "active_discovery", "js_analysis", "validation", "test_planning", "security_testing", "triage"),
        adapters=(*_PASSIVE, *_CRAWL, "apisec-js"),
        limits={"total_requests": 3000, "crawl_depth": 3},
        test_risk_levels=(RiskLevel.PASSIVE,),
    ),  # fmt: skip
    ScanProfile.COMPREHENSIVE: Profile(
        "comprehensive",
        "Standard plus headless browser, JavaScript analysis, bounded route/parameter discovery and "
        "specification imports. Still budgeted and rate limited.",
        stages=(
            "passive_discovery",
            "active_discovery",
            "browser_discovery",
            "js_analysis",
            "validation",
            "test_planning",
            "security_testing",
            "triage",
        ),
        adapters=(*_PASSIVE, *_CRAWL, "playwright", *_JS, *_GUESS),
        limits={"total_requests": 10000, "crawl_depth": 4, "allow_post_reads": True},
        test_risk_levels=(RiskLevel.PASSIVE, RiskLevel.SAFE),
    ),  # fmt: skip
    ScanProfile.AUTHENTICATED: Profile(
        "authenticated",
        "Crawling, browser discovery and validation as explicitly configured synthetic identities.",
        stages=(
            "passive_discovery",
            "active_discovery",
            "browser_discovery",
            "js_analysis",
            "validation",
            "test_planning",
            "security_testing",
            "triage",
        ),
        adapters=(*_PASSIVE, *_CRAWL, "playwright", "apisec-js"),
        limits={"total_requests": 6000, "crawl_depth": 3, "allow_post_reads": True},
        test_risk_levels=(RiskLevel.PASSIVE, RiskLevel.SAFE),
        requires_auth_contexts=True,
        uses_auth_contexts=True,
    ),  # fmt: skip
    ScanProfile.SECURITY: Profile(
        "security",
        "RESERVED. Intended for the future security-testing module. Today it only performs focused "
        "discovery and validation; no security tests exist and none are run.",
        stages=("passive_discovery", "active_discovery", "js_analysis", "validation", "test_planning", "security_testing", "triage"),
        adapters=("dns", "apisec-crawler", "go-crawler", "go-probe", "apisec-js"),
        limits={"total_requests": 8000, "crawl_depth": 3, "allow_post_reads": True},
        test_risk_levels=(RiskLevel.PASSIVE, RiskLevel.SAFE, RiskLevel.INTRUSIVE),
        uses_auth_contexts=True,
    ),  # fmt: skip
    ScanProfile.CUSTOM: Profile(
        "custom",
        "Operator-selected stages and adapters. Nothing runs unless it is named in the configuration.",
        stages=(),
        adapters=(),
        limits={"total_requests": 2000},
    ),
}


def get_profile(name: str) -> Profile:
    from apisec.domain.errors import ValidationFailed

    try:
        return PROFILES[ScanProfile(name)]
    except (ValueError, KeyError) as exc:
        raise ValidationFailed(f"unknown profile {name!r}; choose one of {[p.value for p in ScanProfile]}") from exc
