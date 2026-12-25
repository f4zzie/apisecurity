"""GitHub Global Security Advisories (reviewed), through the public REST API.

https://docs.github.com/en/rest/security-advisories/global-advisories - data is published under
CC-BY 4.0. Unauthenticated access is rate limited to 60 requests/hour; a token is optional and
read from an environment variable named in the source configuration.
"""

from __future__ import annotations

import os
from typing import Any

from apisec.domain.errors import ApisecError
from apisec.infrastructure.crypto import check_env_name
from apisec.infrastructure.net.broker import RequestBroker
from apisec.intelligence.connectors.base import RawResearch, SourceInfo
from apisec.recon.tools._util import parse_ts

API = "https://api.github.com/advisories"


class GitHubAdvisoriesConnector:
    info = SourceInfo(
        key="github-advisories", name="GitHub Security Advisories (reviewed)", kind="advisory_api",
        url="https://github.com/advisories", license="CC-BY-4.0",
        terms_note="Public data via the documented REST API. Respect rate limits; attribute GitHub Advisory Database.",
        hosts=("api.github.com",),
    )  # fmt: skip

    async def fetch(self, broker: RequestBroker | None, config: dict[str, Any], limit: int) -> list[RawResearch]:
        assert broker is not None
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token_env = str(config.get("token_env", ""))
        if token_env and os.environ.get(check_env_name(token_env)):
            headers["Authorization"] = f"Bearer {os.environ[token_env]}"
        params = {"type": "reviewed", "per_page": str(min(max(limit, 1), 100)), "sort": "updated", "direction": "desc"}
        for key in ("ecosystem", "severity", "cwes"):
            if config.get(key):
                params[key] = str(config[key])
        resp = await broker.get(API, params=params, headers=headers, purpose="research:github-advisories")
        if resp.status in (403, 429):
            raise ApisecError("GitHub API rate limit reached; configure token_env or retry later", status=resp.status)
        if resp.status != 200:
            raise ApisecError(f"GitHub API returned HTTP {resp.status}")
        rows = resp.json()
        if not isinstance(rows, list):
            raise ApisecError("unexpected response from the GitHub API")
        return [item for row in rows[:limit] if isinstance(row, dict) and (item := parse_advisory(row))]


def parse_advisory(a: dict[str, Any]) -> RawResearch | None:
    ghsa = a.get("ghsa_id")
    if not isinstance(ghsa, str):
        return None
    vulns = [v for v in a.get("vulnerabilities") or [] if isinstance(v, dict)]
    techs, affected, fixed = [], [], []
    for v in vulns[:50]:
        pkg = v.get("package") or {}
        name = f"{pkg.get('ecosystem', '')}:{pkg.get('name', '')}".strip(":")
        if name:
            techs.append(name)
        first = v.get("first_patched_version")
        first = first.get("identifier") if isinstance(first, dict) else first
        affected.append({"package": name, "range": str(v.get("vulnerable_version_range") or ""), "first_patched": first})
        if first:
            fixed.append(f"{name} >= {first}")
    description = str(a.get("description") or "")
    summary = str(a.get("summary") or "")
    return RawResearch(
        external_id=ghsa, title=summary[:1000] or ghsa, url=str(a.get("html_url") or f"https://github.com/advisories/{ghsa}"),
        # A short derived summary only: the full advisory stays at the source.
        summary=(summary + ". " + " ".join(description.split())[:500]).strip(". ")[:700],
        cve_ids=[a["cve_id"]] if isinstance(a.get("cve_id"), str) else [], ghsa_ids=[ghsa],
        cwe_ids=[str(c.get("cwe_id")) for c in a.get("cwes") or [] if isinstance(c, dict) and c.get("cwe_id")],
        severity=str(a.get("severity") or "").lower(), technologies=list(dict.fromkeys(techs)), affected_versions=affected,
        remediation=("Upgrade: " + "; ".join(dict.fromkeys(fixed))) if fixed else "",
        references=[r for r in a.get("references") or [] if isinstance(r, str)][:20],
        attribution="GitHub Advisory Database", published_at=parse_ts(a.get("published_at")), updated_at=parse_ts(a.get("updated_at")),
        content_basis=summary + description + str(a.get("updated_at")),
    )  # fmt: skip
