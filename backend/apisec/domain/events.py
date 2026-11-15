"""Value objects that flow between adapters, the engine and persistence."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from apisec.domain.enums import ApiType, Classification, ParamLocation


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class ParameterSpec:
    name: str
    location: ParamLocation
    required: bool = False
    schema_type: str | None = None
    example_class: str | None = None  # classification of an observed value, never the value
    source: str = ""


@dataclass
class DiscoveryEvent:
    """One immutable observation emitted by an adapter. Adapters never write endpoints/findings."""

    source: str  # adapter name
    kind: str  # url | host | endpoint | parameter | secret_indicator | note
    classification: Classification
    url: str | None = None
    host: str | None = None
    method: str | None = None
    path_template: str | None = None
    api_type: ApiType = ApiType.UNKNOWN
    parameters: list[ParameterSpec] = field(default_factory=list)
    request_content_types: list[str] = field(default_factory=list)
    response_content_types: list[str] = field(default_factory=list)
    request_schema: dict[str, Any] | None = None
    response_schemas: dict[str, Any] | None = None
    auth: list[str] = field(default_factory=list)
    status_code: int | None = None
    deprecated: bool = False
    spec_ref: str | None = None
    observed_at: datetime = field(default_factory=utcnow)
    source_timestamp: datetime | None = None
    raw: dict[str, Any] = field(default_factory=dict)


def classify_value(value: str) -> str:
    """Describe a parameter value without retaining it."""
    import re

    if value == "":
        return "empty"
    if re.fullmatch(r"-?\d+", value):
        return "integer"
    if re.fullmatch(r"-?\d+\.\d+", value):
        return "number"
    if value.lower() in ("true", "false"):
        return "boolean"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value, re.I):
        return "uuid"
    if re.fullmatch(r"https?://\S+", value):
        return "url"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", value, re.I):
        return "email"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}([T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?)?", value):
        return "date"
    if re.fullmatch(r"eyJ[\w-]+\.[\w-]+\.[\w-]*", value):
        return "jwt"
    if len(value) >= 24 and re.fullmatch(r"[A-Za-z0-9+/_=-]+", value):
        return "opaque_token"
    return "string"
