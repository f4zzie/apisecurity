"""Operator-supplied export file (for example an authorised HackerOne or Bugcrowd report export).

APIsec does not log in to disclosure platforms or scrape them. The operator exports what they are
entitled to, places the JSON file on the server, and acknowledges that authorisation. Only a short
summary is kept; attachments and proof-of-concept content are ignored.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from apisec.domain.coerce import as_dict
from apisec.domain.errors import ValidationFailed
from apisec.infrastructure.net.broker import RequestBroker
from apisec.intelligence.classify import extract_ids
from apisec.intelligence.connectors.base import RawResearch, SourceInfo
from apisec.recon.importers.safeload import load_json
from apisec.recon.tools._util import parse_ts


class LocalExportConnector:
    info = SourceInfo(
        key="local-export", name="Operator-supplied report export", kind="disclosure_export", url="",
        license="as provided by the operator",
        terms_note="Only ingest exports you are authorised to hold. Private reports require explicit acknowledgement.",
        requires_authorization=True,
    )  # fmt: skip

    async def fetch(self, broker: RequestBroker | None, config: dict[str, Any], limit: int) -> list[RawResearch]:
        path = Path(str(config.get("path", "")))
        if not path.is_file():
            raise ValidationFailed("local-export needs config.path pointing to a JSON export file on the server")
        doc = load_json(path.read_bytes())
        rows = doc if isinstance(doc, list) else doc.get("reports") or doc.get("data") or [] if isinstance(doc, dict) else []
        out = []
        for row in rows[:limit]:
            if not isinstance(row, dict):
                continue
            attrs = as_dict(row.get("attributes")) or row
            ident = str(row.get("id") or attrs.get("id") or "")
            title = str(attrs.get("title") or "")
            if not ident or not title:
                continue
            text = " ".join(str(attrs.get(k) or "") for k in ("vulnerability_information", "summary", "description"))
            ids = extract_ids(f"{title} {text} {attrs.get('cve_ids', '')} {attrs.get('weakness', '')}")
            out.append(RawResearch(
                external_id=ident, title=title[:1000], url=str(attrs.get("url") or ""),
                summary=" ".join(text.split())[:600], cve_ids=ids["cve"], ghsa_ids=ids["ghsa"], cwe_ids=ids["cwe"],
                severity=str(attrs.get("severity") or attrs.get("severity_rating") or "").lower(),
                attribution=str(config.get("attribution") or "operator export"),
                published_at=parse_ts(attrs.get("disclosed_at") or attrs.get("created_at")),
                content_basis=json.dumps(attrs, sort_keys=True, default=str),
            ))  # fmt: skip
        return out
