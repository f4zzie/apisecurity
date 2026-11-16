"""Source connector contract. A connector fetches and normalises; it never stores or executes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from apisec.infrastructure.net.broker import RequestBroker


@dataclass(frozen=True)
class SourceInfo:
    key: str
    name: str
    kind: str  # advisory_api | disclosure_export | curated
    url: str
    license: str
    terms_note: str
    # True for sources that can contain non-public material (programme exports). The operator
    # must acknowledge that they are authorised to ingest it before a sync is allowed.
    requires_authorization: bool = False
    hosts: tuple[str, ...] = ()  # hosts the connector may contact, all on 443


@dataclass
class RawResearch:
    """One normalised research item, before de-duplication and classification."""

    external_id: str
    title: str
    url: str
    summary: str
    doc_format: str = "json"
    cve_ids: list[str] = field(default_factory=list)
    ghsa_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    severity: str = ""
    technologies: list[str] = field(default_factory=list)
    affected_versions: list[dict[str, Any]] = field(default_factory=list)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    attribution: str = ""
    published_at: datetime | None = None
    updated_at: datetime | None = None
    content_basis: str = ""  # text the content hash is computed over


class Connector(Protocol):
    info: SourceInfo

    async def fetch(self, broker: RequestBroker | None, config: dict[str, Any], limit: int) -> list[RawResearch]: ...
