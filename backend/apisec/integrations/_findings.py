from __future__ import annotations

from typing import Any

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent

_SEV = {"critical": "critical", "high": "high", "error": "high", "medium": "medium", "warning": "medium",
        "moderate": "medium", "low": "low", "note": "low", "info": "informational", "informational": "informational"}  # fmt: skip


def external_finding(
    source: str, title: str, *, severity: str = "medium", url: str | None = None, method: str | None = None,
    rule_id: str = "", description: str = "", remediation: str = "", location: str = "", cwe: str = "",
    extra: dict[str, Any] | None = None,
) -> DiscoveryEvent:  # fmt: skip
    """A result reported by an external tool. It enters APIsec as an *unvalidated candidate*:
    the tool does not own the finding lifecycle, severity mapping or confidence."""
    return DiscoveryEvent(
        source=source, kind="external_finding", classification=Classification.OBSERVED, url=url,
        method=method.upper() if method else None,
        raw={"title": title[:300], "severity": _SEV.get(severity.lower(), "medium"), "rule_id": rule_id[:200],
             "description": description[:4000], "remediation": remediation[:2000], "location": location[:500],
             "cwe": cwe[:20], **(extra or {})},
    )  # fmt: skip
