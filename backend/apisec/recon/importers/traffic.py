"""Proxy-traffic imports: HAR, Burp Suite XML, Caido JSON export, mitmproxy flow files.

Imported traffic is evidence of what *was* observed (classification: observed, with the source's
own timestamps). Request/response bodies are reduced to parameter names and content types;
credentials in headers are never copied into events.
"""

from __future__ import annotations

import base64
import binascii
import json
import xml.etree.ElementTree as ET  # noqa: S405 - hardened below: DTDs/entities rejected before parsing
from typing import Any
from urllib.parse import parse_qsl

from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.errors import UnsafeDocument
from apisec.domain.events import DiscoveryEvent, ParameterSpec, classify_value
from apisec.recon.importers.result import ImportResult
from apisec.recon.importers.safeload import check_size, load_json
from apisec.recon.tools._util import parse_ts

MAX_ENTRIES = 100_000
_CRED_HEADERS = {"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token"}
_SKIP_HEADERS = {"host", "user-agent", "accept", "accept-encoding", "accept-language", "connection", "content-length",
                 "content-type", "referer", "origin", "cache-control", "pragma", "upgrade-insecure-requests",
                 "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "sec-ch-ua",
                 "sec-ch-ua-mobile", "sec-ch-ua-platform", "if-none-match", "if-modified-since", "te", "priority"}  # fmt: skip


def _event(
    source: str, method: str, url: str, headers: list[tuple[str, str]], body: bytes | str | None,
    status: int | None, resp_ctype: str, ts: Any, extra: dict[str, Any],
) -> DiscoveryEvent | None:  # fmt: skip
    if not url.startswith(("http://", "https://")):
        return None
    params: list[ParameterSpec] = []
    for k, v in parse_qsl(url.partition("?")[2], keep_blank_values=True):
        params.append(ParameterSpec(k, ParamLocation.QUERY, example_class=classify_value(v), source=source))
    req_ctype, auth = "", []
    for k, v in headers:
        lk = k.lower()
        if lk == "content-type":
            req_ctype = v.split(";")[0].strip().lower()
        elif lk in _CRED_HEADERS:
            auth.append("bearer" if v.lower().startswith("bearer ") else "cookie" if lk == "cookie" else lk)
        elif lk not in _SKIP_HEADERS and not lk.startswith(":"):
            params.append(ParameterSpec(k, ParamLocation.HEADER, source=source))
    if body:
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
        if "json" in req_ctype:
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    params += [ParameterSpec(str(k), ParamLocation.BODY, source=source) for k in list(parsed)[:200]]
            except ValueError:
                pass
        elif "x-www-form-urlencoded" in req_ctype:
            params += [ParameterSpec(k, ParamLocation.BODY, source=source) for k, _ in parse_qsl(text[:100_000], keep_blank_values=True)]
    return DiscoveryEvent(
        source=source, kind="url", classification=Classification.OBSERVED, url=url, method=method.upper(),
        parameters=params, request_content_types=[req_ctype] if req_ctype else [],
        response_content_types=[resp_ctype] if resp_ctype else [], auth=list(dict.fromkeys(auth)),
        status_code=status, source_timestamp=parse_ts(ts), raw=extra,
    )  # fmt: skip


def import_har(data: bytes, name: str = "har") -> ImportResult:
    doc = load_json(data)
    entries = ((doc.get("log") or {}).get("entries") if isinstance(doc, dict) else None)
    if not isinstance(entries, list):
        raise UnsafeDocument("not a HAR file (missing log.entries)")
    result = ImportResult(kind="har")
    creator = ((doc.get("log") or {}).get("creator") or {}).get("name", "")
    for e in entries[:MAX_ENTRIES]:
        req = e.get("request") if isinstance(e, dict) else None
        if not isinstance(req, dict) or not isinstance(req.get("url"), str):
            continue
        resp = e.get("response") if isinstance(e.get("response"), dict) else {}
        headers = [(str(h.get("name", "")), str(h.get("value", ""))) for h in req.get("headers") or [] if isinstance(h, dict)]
        post = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        if post.get("mimeType") and not any(k.lower() == "content-type" for k, _ in headers):
            headers.append(("Content-Type", str(post["mimeType"])))
        status = resp.get("status")
        ev = _event(name, str(req.get("method") or "GET"), req["url"], headers, post.get("text"),
                    status if isinstance(status, int) and status > 0 else None,
                    str((resp.get("content") or {}).get("mimeType", "")).split(";")[0],
                    e.get("startedDateTime"), {"creator": str(creator)[:100]})  # fmt: skip
        if ev:
            result.events.append(ev)
    if len(entries) > MAX_ENTRIES:
        result.warn(f"HAR has {len(entries)} entries; only the first {MAX_ENTRIES} were imported")
    result.meta = {"entries": len(entries), "imported": len(result.events), "creator": str(creator)[:100]}
    return result


def _parse_raw_request(raw: bytes) -> tuple[list[tuple[str, str]], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    headers = []
    for line in head.split(b"\r\n")[1:200]:
        k, sep, v = line.partition(b":")
        if sep:
            headers.append((k.decode("latin-1").strip(), v.decode("latin-1").strip()))
    return headers, body[:1_000_000]


def _b64(text: str | None, is_b64: bool) -> bytes:
    if not text:
        return b""
    if not is_b64:
        return text.encode("utf-8", "replace")
    try:
        return base64.b64decode(text, validate=False)
    except (binascii.Error, ValueError):
        return b""


def import_burp(data: bytes, name: str = "burp") -> ImportResult:
    """Burp Suite 'Save items' XML (Proxy history / Site map) and Burp issue-export XML."""
    check_size(data)
    lowered = data.lower()
    if b"<!entity" in lowered or b"<!doctype" in lowered:
        raise UnsafeDocument("XML DTDs and entity declarations are not allowed")
    try:
        root = ET.fromstring(data)  # noqa: S314 - entity declarations rejected above
    except ET.ParseError as exc:
        raise UnsafeDocument(f"invalid XML: {exc}") from exc
    result = ImportResult(kind="burp")
    if root.tag == "issues":
        for issue in list(root.iter("issue"))[:MAX_ENTRIES]:
            g = lambda t: (issue.findtext(t) or "").strip()  # noqa: E731
            host, path = g("host"), g("path")
            url = host.rstrip("/") + path if host else ""
            result.findings.append({
                "source": name, "external_id": g("serialNumber"), "type": g("type"), "title": g("name")[:300],
                "severity": g("severity").lower(), "confidence": g("confidence").lower(), "url": url,
                "detail": g("issueDetail")[:4000], "background": g("issueBackground")[:2000],
                "remediation": g("remediationBackground")[:2000],
            })  # fmt: skip
            if url.startswith("http"):
                ev = _event(name, "GET", url, [], None, None, "", None, {"from": "issue-export"})
                if ev:
                    result.events.append(ev)
        result.meta = {"format": "burp-issues", "issues": len(result.findings), "burp_version": root.get("burpVersion", "")}
        return result
    if root.tag != "items":
        raise UnsafeDocument("not a Burp XML export (expected <items> or <issues>)")
    for item in list(root.iter("item"))[:MAX_ENTRIES]:
        url = (item.findtext("url") or "").strip()
        method = (item.findtext("method") or "GET").strip()
        req_el = item.find("request")
        raw = _b64(req_el.text if req_el is not None else None, req_el is not None and req_el.get("base64") == "true")
        headers, body = _parse_raw_request(raw) if raw else ([], b"")
        status_text = (item.findtext("status") or "").strip()
        ev = _event(name, method, url, headers, body, int(status_text) if status_text.isdigit() else None,
                    (item.findtext("mimetype") or "").lower(), (item.findtext("time") or "").strip() or None,
                    {"burp_time": (item.findtext("time") or "").strip(), "comment": (item.findtext("comment") or "")[:200]})  # fmt: skip
        if ev:
            if ev.source_timestamp is None and ev.raw.get("burp_time"):
                from email.utils import parsedate_to_datetime

                try:
                    ev.source_timestamp = parsedate_to_datetime(ev.raw["burp_time"])
                except (TypeError, ValueError):
                    pass
            result.events.append(ev)
    result.meta = {"format": "burp-items", "imported": len(result.events), "burp_version": root.get("burpVersion", "")}
    return result


def import_caido(data: bytes, name: str = "caido") -> ImportResult:
    """Caido request export (JSON array). Field names follow Caido's export and GraphQL schema."""
    doc = load_json(data)
    rows = doc if isinstance(doc, list) else (doc.get("requests") or doc.get("data") or []) if isinstance(doc, dict) else []
    if not isinstance(rows, list):
        raise UnsafeDocument("not a Caido export (expected a JSON array of requests)")
    result = ImportResult(kind="caido")
    for row in rows[:MAX_ENTRIES]:
        if not isinstance(row, dict):
            continue
        req = row.get("request") if isinstance(row.get("request"), dict) else row
        host, path = req.get("host"), req.get("path") or "/"
        if not isinstance(host, str):
            continue
        tls = bool(req.get("is_tls", req.get("isTls", True)))
        port = req.get("port")
        scheme = "https" if tls else "http"
        default = 443 if tls else 80
        netloc = host if not isinstance(port, int) or port == default else f"{host}:{port}"
        query = req.get("query") or ""
        url = f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")
        raw = _b64(req.get("raw"), True) if isinstance(req.get("raw"), str) else b""
        headers, body = _parse_raw_request(raw) if raw else ([], b"")
        resp = row.get("response") if isinstance(row.get("response"), dict) else {}
        status = resp.get("status_code", resp.get("statusCode"))
        ev = _event(name, str(req.get("method") or "GET"), url, headers, body,
                    status if isinstance(status, int) else None, "",
                    req.get("created_at", req.get("createdAt")), {"caido_id": str(req.get("id", ""))[:64]})  # fmt: skip
        if ev:
            result.events.append(ev)
    result.meta = {"imported": len(result.events)}
    return result


# ---- mitmproxy flow files (tnetstring serialisation) ------------------------------------
def _tnet(data: bytes, pos: int) -> tuple[Any, int]:
    colon = data.index(b":", pos, pos + 12)
    length = int(data[pos:colon])
    start, end = colon + 1, colon + 1 + length
    if end >= len(data):
        raise ValueError("truncated tnetstring")
    payload, tag = data[start:end], data[end : end + 1]
    if tag in (b",",):
        return payload, end + 1
    if tag == b";":
        return payload.decode("utf-8", "replace"), end + 1
    if tag == b"#":
        return int(payload), end + 1
    if tag == b"^":
        return float(payload), end + 1
    if tag == b"!":
        return payload == b"true", end + 1
    if tag == b"~":
        return None, end + 1
    if tag == b"]":
        items, p = [], 0
        while p < len(payload):
            v, p = _tnet(payload, p)
            items.append(v)
        return items, end + 1
    if tag == b"}":
        d: dict[Any, Any] = {}
        p = 0
        while p < len(payload):
            k, p = _tnet(payload, p)
            v, p = _tnet(payload, p)
            d[k.decode() if isinstance(k, bytes) else k] = v
        return d, end + 1
    raise ValueError(f"unknown tnetstring tag {tag!r}")


def _s(v: Any) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v or "")


def import_mitmproxy(data: bytes, name: str = "mitmproxy") -> ImportResult:
    check_size(data, 200 * 1024 * 1024)
    result = ImportResult(kind="mitmproxy")
    pos = 0
    try:
        while pos < len(data) and len(result.events) < MAX_ENTRIES:
            flow, pos = _tnet(data, pos)
            if not isinstance(flow, dict) or flow.get("type") != "http":
                continue
            req = flow.get("request") or {}
            scheme, host, port, path = _s(req.get("scheme")), _s(req.get("host")), req.get("port"), _s(req.get("path"))
            if not host:
                continue
            default = 443 if scheme == "https" else 80
            netloc = host if port in (None, default) else f"{host}:{port}"
            headers = [(_s(h[0]), _s(h[1])) for h in req.get("headers") or [] if isinstance(h, list) and len(h) == 2]
            resp = flow.get("response") or {}
            rct = next((_s(h[1]).split(";")[0] for h in resp.get("headers") or []
                        if isinstance(h, list) and _s(h[0]).lower() == "content-type"), "")  # fmt: skip
            ev = _event(name, _s(req.get("method")) or "GET", f"{scheme}://{netloc}{path}", headers,
                        req.get("content") if isinstance(req.get("content"), bytes) else None,
                        resp.get("status_code") if isinstance(resp.get("status_code"), int) else None, rct,
                        req.get("timestamp_start"), {"flow_id": _s(flow.get("id"))[:64]})  # fmt: skip
            if ev:
                result.events.append(ev)
    except (ValueError, IndexError, RecursionError) as exc:
        if not result.events:
            raise UnsafeDocument(f"not a mitmproxy flow file: {exc}") from exc
        result.warn("flow file is truncated or corrupt after the imported entries")
    result.meta = {"imported": len(result.events)}
    return result
