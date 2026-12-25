"""Operator-supplied export file (for example an authorised HackerOne or Bugcrowd report export).

APIsec does not log in to disclosure platforms or scrape them. The operator exports what they are
entitled to, places the JSON file on the server, and acknowledges that authorisation. Only a short
summary is kept. The body of a report, where proof-of-concept steps are written, is searched for
identifiers and then dropped, and code is removed from the summary.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from apisec.domain.coerce import as_dict, as_list, clean_text
from apisec.domain.errors import ValidationFailed
from apisec.domain.redaction import Redactor
from apisec.infrastructure.net.broker import RequestBroker
from apisec.intelligence.classify import extract_ids
from apisec.intelligence.connectors.base import RawResearch, SourceInfo
from apisec.recon.importers.safeload import load_json
from apisec.recon.tools._util import parse_ts

_SEVERITIES = ("critical", "high", "medium", "low")
_CODE = re.compile(r"```.*?(?:```|\Z)|~~~.*?(?:~~~|\Z)|<(?:pre|code|script)\b.*?(?:</(?:pre|code|script)>|\Z)|`[^`\n]*`", re.S | re.I)
_COMMAND = re.compile(  # with its continuation lines, or the header lines of a raw request
    r"^[ \t]*(?:(?:[$#>][ \t]|(?:curl|wget|python3?|bash|sh|nc|sqlmap|ffuf)[ \t])(?:[^\n]*\\\n)*[^\n]*"
    r"|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[ \t]+\S+[ \t]+HTTP/[^\n]*(?:\n[ \t]*[^\s:]+:[^\n]*)*)",
    re.M,
)


def prose(text: str) -> str:
    """The sentences of a report, without code blocks, commands and raw requests."""
    return " ".join(_COMMAND.sub(" ", _CODE.sub(" ", text.replace("\r\n", "\n"))).split())


def _short_id(value: str) -> str:
    """At most 300 characters, the same for the same id every time, and different for different ids."""
    return value if len(value) <= 300 else f"{value[:235]}-{hashlib.sha256(value.encode()).hexdigest()}"


def _plain_url(value: str) -> str:
    """The address of a report without the parts that can carry a credential: user info, query and fragment."""
    try:
        u = urlsplit(value.strip())
    except ValueError:
        return ""
    return urlunsplit((u.scheme, u.netloc.rpartition("@")[2], u.path, "", "")) if u.scheme in ("http", "https") else ""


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
        return self.parse(path.read_bytes(), config, limit)

    def parse(self, data: bytes, config: dict[str, Any], limit: int) -> list[RawResearch]:
        """Titles, summaries and identifiers only. Recognised secrets are removed; report bodies and code are not kept."""
        doc = load_json(data)
        rows = doc if isinstance(doc, list) else doc.get("reports") or doc.get("data") or doc if isinstance(doc, dict) else []
        rows = [rows] if isinstance(rows, dict) else as_list(rows)
        redactor = Redactor()
        out: list[RawResearch] = []
        for row in rows:
            if len(out) >= limit:  # counts reports, not rows: an unusable row must not hide that the file holds more
                break
            if not isinstance(row, dict):
                continue
            attrs = as_dict(row.get("attributes")) or row
            ident = _short_id(clean_text(row.get("id") or attrs.get("id")).strip())
            title = redactor.text(clean_text(attrs.get("title")))
            if not ident or not title:
                continue
            summary = " ".join(clean_text(attrs.get(k)) for k in ("summary", "description"))
            body = clean_text(attrs.get("vulnerability_information"))
            severity = clean_text(attrs.get("severity") or attrs.get("severity_rating")).strip().lower()
            ids = extract_ids(f"{title} {summary} {body} {attrs.get('cve_ids', '')} {attrs.get('weakness', '')}")
            out.append(RawResearch(
                external_id=ident, title=title[:1000], url=_plain_url(clean_text(attrs.get("url"))),
                summary=redactor.text(prose(summary))[:600], cve_ids=ids["cve"], ghsa_ids=ids["ghsa"], cwe_ids=ids["cwe"],
                severity={"moderate": "medium"}.get(severity, severity if severity in _SEVERITIES else ""),
                attribution=clean_text(config.get("attribution")) or "operator export",
                published_at=parse_ts(attrs.get("disclosed_at") or attrs.get("created_at")),
                content_basis=json.dumps(attrs, sort_keys=True, default=str),
            ))  # fmt: skip
        return out
