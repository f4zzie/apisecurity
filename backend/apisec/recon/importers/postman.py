"""Postman collection v2.0/v2.1 import. Pre-request and test scripts are counted, never run."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl

from apisec.domain.coerce import as_dict
from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.errors import UnsafeDocument
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.importers.result import ImportResult
from apisec.recon.importers.safeload import load_json

_SENSITIVE_AUTH_KEYS = ("auth",)


def _subst(text: str, variables: dict[str, str]) -> str:
    for _ in range(5):
        changed = False
        for k, v in variables.items():
            token = "{{" + k + "}}"
            if token in text:
                text, changed = text.replace(token, v), True
        if not changed:
            break
    return text


def _url(u: Any, variables: dict[str, str]) -> tuple[str | None, list[str], str | None]:
    """Return (concrete url, path variable names, path template)."""
    if isinstance(u, str):
        raw, path_vars = u, []
    elif isinstance(u, dict):
        raw_value = u.get("raw")
        raw = raw_value if isinstance(raw_value, str) else ""
        path_vars = [str(v.get("key")) for v in u.get("variable") or [] if isinstance(v, dict) and v.get("key")]
        if not raw:
            host = ".".join(u["host"]) if isinstance(u.get("host"), list) else str(u.get("host") or "")
            path = "/".join(str(p) for p in u["path"]) if isinstance(u.get("path"), list) else str(u.get("path") or "")
            raw = f"{u.get('protocol') or 'https'}://{host}/{path}"
    else:
        return None, [], None
    raw = _subst(raw, variables)
    if "{{" in raw:
        return None, path_vars, None
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    base, _, _ = raw.partition("?")
    segs = base.split("/")
    template_segs = ["{" + s[1:] + "}" if s.startswith(":") and len(s) > 1 else s for s in segs]
    template = "/" + "/".join(template_segs[3:]) if len(segs) > 3 else "/"
    has_tpl = template_segs != segs
    return raw, path_vars, template if has_tpl else None


def import_postman(data: bytes, base_url: str | None = None, name: str = "postman") -> ImportResult:
    doc = load_json(data)
    if not isinstance(doc, dict) or "item" not in doc:
        raise UnsafeDocument("not a Postman collection (no 'item' array)")
    schema = str((doc.get("info") or {}).get("schema", ""))
    if schema and "collection/v2" not in schema:
        raise UnsafeDocument("only Postman collection format v2.0/v2.1 is supported")
    result = ImportResult(kind="postman")
    variables = {str(v.get("key")): str(v.get("value", "")) for v in doc.get("variable") or []
                 if isinstance(v, dict) and v.get("key")}  # fmt: skip
    if base_url:
        for key in ("baseUrl", "base_url", "url", "host"):
            variables.setdefault(key, base_url.rstrip("/"))
    scripts = sum(1 for e in doc.get("event") or [] if isinstance(e, dict) and e.get("script"))
    unresolved = 0
    stack: list[tuple[Any, tuple[str, ...]]] = [(i, ()) for i in reversed(doc.get("item") or [])]
    while stack:
        item, folder = stack.pop()
        if not isinstance(item, dict):
            continue
        scripts += sum(1 for e in item.get("event") or [] if isinstance(e, dict) and e.get("script"))
        if isinstance(item.get("item"), list):
            stack.extend((c, (*folder, str(item.get("name", "")))) for c in reversed(item["item"]))
            continue
        req = item.get("request")
        if isinstance(req, str):
            req = {"url": req, "method": "GET"}
        if not isinstance(req, dict):
            continue
        url, path_vars, template = _url(req.get("url"), variables)
        if url is None:
            unresolved += 1
            continue
        params: list[ParameterSpec] = []
        query = url.partition("?")[2]
        for k, _v in parse_qsl(query, keep_blank_values=True):
            params.append(ParameterSpec(k, ParamLocation.QUERY, source=name))
        params += [ParameterSpec(v, ParamLocation.PATH, True, source=name) for v in path_vars]
        ctypes: list[str] = []
        for h in req.get("header") or []:
            if isinstance(h, dict) and isinstance(h.get("key"), str):
                if h["key"].lower() == "content-type":
                    ctypes.append(str(h.get("value", "")).split(";")[0])
                elif h["key"].lower() not in ("authorization", "cookie"):
                    params.append(ParameterSpec(h["key"], ParamLocation.HEADER, source=name))
        body = as_dict(req.get("body"))
        mode = body.get("mode")
        if mode in ("urlencoded", "formdata"):
            params += [ParameterSpec(str(f["key"]), ParamLocation.BODY, source=name)
                       for f in body.get(mode) or [] if isinstance(f, dict) and f.get("key")]  # fmt: skip
        elif mode == "raw" and isinstance(body.get("raw"), str):
            import json

            try:
                parsed = json.loads(body["raw"])
                if isinstance(parsed, dict):
                    params += [ParameterSpec(str(k), ParamLocation.BODY, source=name) for k in list(parsed)[:200]]
                    ctypes = ctypes or ["application/json"]
            except ValueError:
                pass
        elif mode == "graphql":
            ctypes = ctypes or ["application/json"]
        auth = req.get("auth") or doc.get("auth")
        auth_kinds = [str(auth.get("type"))] if isinstance(auth, dict) and auth.get("type") else []
        result.events.append(DiscoveryEvent(
            source=name, kind="endpoint", classification=Classification.SPEC_DEFINED, url=url,
            method=str(req.get("method") or "GET").upper(), path_template=template, parameters=params,
            request_content_types=ctypes, auth=auth_kinds,
            raw={"name": str(item.get("name", ""))[:200], "folder": "/".join(folder)[:300]},
        ))  # fmt: skip
    if scripts:
        result.warn(f"{scripts} Postman script(s) were present and were NOT executed (scripts are treated as inert text)")
    if unresolved:
        result.warn(f"{unresolved} request(s) skipped: URL contains unresolved {{{{variables}}}}; pass a base URL")
    result.meta = {"name": str((doc.get("info") or {}).get("name", ""))[:200], "requests": len(result.events),
                   "scripts_ignored": scripts, "unresolved": unresolved}  # fmt: skip
    return result
