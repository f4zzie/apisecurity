from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.base import AdapterContext
from apisec.recon.process import safe_arg


def url_event(
    source: str,
    url: str,
    classification: Classification,
    *,
    method: str | None = None,
    status: int | None = None,
    raw: dict[str, Any] | None = None,
    ts: datetime | None = None,
    params: list[ParameterSpec] | None = None,
) -> DiscoveryEvent:
    return DiscoveryEvent(
        source=source, kind="url", classification=classification, url=url.strip(),
        method=method.upper() if method else None, status_code=status, raw=raw or {},
        source_timestamp=ts, parameters=params or [],
    )  # fmt: skip


def loads(line: str) -> dict[str, Any]:
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def looks_like_url(value: str) -> bool:
    return value.startswith(("http://", "https://")) and len(value) < 8192 and " " not in value


def write_list(ctx: AdapterContext, name: str, items: list[str]) -> Path:
    path = ctx.workdir / name
    path.write_text("\n".join(safe_arg(i) for i in items) + "\n")
    return path


def target_args(ctx: AdapterContext, limit: int = 50) -> list[str]:
    return [safe_arg(t) for t in ctx.targets[:limit]]


def hosts_of(urls: list[str]) -> list[str]:
    return list(dict.fromkeys(h for u in urls if (h := urlsplit(u).hostname)))


def rate(ctx: AdapterContext) -> int:
    return max(1, int(min(ctx.limits.per_host_rps, ctx.limits.global_rps)))


def threads(ctx: AdapterContext) -> int:
    return max(1, min(ctx.limits.per_host_concurrency, ctx.limits.global_concurrency))


def parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(float(value), UTC)
        s = str(value)
        if s.isdigit() and len(s) == 14:  # wayback timestamp
            return datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def query_param(name: str, source: str) -> ParameterSpec:
    return ParameterSpec(name=name, location=ParamLocation.QUERY, source=source)
