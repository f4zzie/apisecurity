from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from apisec.domain.events import DiscoveryEvent


@dataclass
class ImportResult:
    kind: str
    events: list[DiscoveryEvent] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)  # external findings, kept as candidates

    def warn(self, message: str) -> None:
        if len(self.warnings) < 200:
            self.warnings.append(message)
