"""OpenAPI 2.0 / 3.0 / 3.1 / 3.2 import.

* remote ``$ref`` resolution is off (and stays off unless the operator pre-bundles the file);
* reference expansion is bounded and cycle-safe;
* declared ``servers`` are data: they are reported, and only become requestable endpoints if the
  operator's scope already includes them.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from apisec.domain.coerce import as_dict
from apisec.domain.enums import ApiType, Classification, ParamLocation
from apisec.domain.errors import UnsafeDocument
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.importers.result import ImportResult
from apisec.recon.importers.safeload import load_structured

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace", "query")
MAX_REF_EXPANSIONS = 200_000
MAX_SCHEMA_DEPTH = 8
MAX_OPERATIONS = 20_000
_LOC = {"path": ParamLocation.PATH, "query": ParamLocation.QUERY, "header": ParamLocation.HEADER,
        "cookie": ParamLocation.COOKIE, "formData": ParamLocation.BODY, "body": ParamLocation.BODY,
        "querystring": ParamLocation.QUERY}  # fmt: skip


class _Resolver:
    def __init__(self, doc: dict[str, Any], result: ImportResult) -> None:
        self.doc = doc
        self.result = result
        self.expansions = 0
        self.max_expansions = MAX_REF_EXPANSIONS
        self.remote_refs: set[str] = set()

    def pointer(self, ref: str) -> Any:
        if not ref.startswith("#"):
            self.remote_refs.add(ref[:200])
            return None
        cur: Any = self.doc
        for part in ref[1:].split("/"):
            if part == "":
                continue
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                return None
        return cur

    def deref(self, node: Any, hops: int = 0) -> Any:
        """Follow a chain of $refs on one object (not deep)."""
        while isinstance(node, dict) and isinstance(node.get("$ref"), str) and hops < 20:
            self._count()
            target = self.pointer(node["$ref"])
            if target is None:
                return {"x-apisec-unresolved-ref": node["$ref"][:200]}
            node, hops = target, hops + 1
        return node

    def _count(self) -> None:
        self.expansions += 1
        if self.expansions > self.max_expansions:
            raise UnsafeDocument(f"more than {self.max_expansions} $ref expansions; refusing to continue")

    def expand(self, node: Any, depth: int = 0, trail: tuple[str, ...] = ()) -> Any:
        """Deep, bounded expansion used for stored request/response schemas."""
        if depth > MAX_SCHEMA_DEPTH:
            return {"x-apisec-truncated": True}
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if ref in trail:
                    return {"x-apisec-ref-cycle": ref[:200]}
                self._count()
                target = self.pointer(ref)
                if target is None:
                    return {"x-apisec-unresolved-ref": ref[:200]}
                return self.expand(target, depth + 1, (*trail, ref))
            return {str(k): self.expand(v, depth + 1, trail) for k, v in list(node.items())[:500]}
        if isinstance(node, list):
            return [self.expand(v, depth + 1, trail) for v in node[:500]]
        return node


def detect_version(doc: dict[str, Any]) -> str:
    if str(doc.get("swagger", "")).startswith("2."):
        return "2.0"
    v = str(doc.get("openapi", ""))
    m = re.match(r"^3\.(0|1|2)(\.\d+)?", v)
    if m:
        return f"3.{m.group(1)}"
    raise UnsafeDocument("not an OpenAPI 2.0/3.0/3.1/3.2 document (missing or unsupported version field)")


def _servers(doc: dict[str, Any], version: str, base_url: str | None) -> list[str]:
    out: list[str] = []
    if version == "2.0":
        host = doc.get("host")
        if isinstance(host, str) and host:
            for scheme in doc.get("schemes") or ["https"]:
                if scheme in ("http", "https"):
                    out.append(f"{scheme}://{host}{doc.get('basePath') or ''}")
        elif base_url:
            out.append(base_url.rstrip("/") + str(doc.get("basePath") or ""))
    else:
        for s in (doc.get("servers") or [])[:50]:
            if not isinstance(s, dict) or not isinstance(s.get("url"), str):
                continue
            url = s["url"]
            for name, var in (s.get("variables") or {}).items():
                if isinstance(var, dict):
                    url = url.replace("{" + str(name) + "}", str(var.get("default", "")))
            if url.startswith(("http://", "https://")):
                out.append(url)
            elif base_url:
                out.append(urljoin(base_url.rstrip("/") + "/", url.lstrip("/")))
    return list(dict.fromkeys(u.rstrip("/") for u in out))


def _schema_type(schema: Any) -> str | None:
    if isinstance(schema, dict):
        t = schema.get("type")
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), None)
        if isinstance(t, str):
            return f"{t}:{schema['format']}" if isinstance(schema.get("format"), str) else t
    return None


def import_openapi(data: bytes, base_url: str | None = None, name: str = "openapi") -> ImportResult:
    doc = load_structured(data)
    if not isinstance(doc, dict):
        raise UnsafeDocument("OpenAPI document must be an object")
    version = detect_version(doc)
    result = ImportResult(kind="openapi")
    res = _Resolver(doc, result)
    declared = _servers(doc, version, None)
    bases = [base_url.rstrip("/")] if base_url else declared
    if not bases:
        raise UnsafeDocument("the document declares no absolute server URL; pass a base URL for the import")
    if version == "2.0":
        schemes = doc.get("securityDefinitions") or {}
        global_consumes = doc.get("consumes") or []
        global_produces = doc.get("produces") or []
    else:
        schemes = (doc.get("components") or {}).get("securitySchemes") or {}
        global_consumes = global_produces = []
    global_security = doc.get("security")
    paths = doc.get("paths") or {}
    if not isinstance(paths, dict):
        raise UnsafeDocument("'paths' must be an object")
    count = 0
    for raw_path, item in paths.items():
        item = res.deref(item)
        if not isinstance(raw_path, str) or not isinstance(item, dict) or not raw_path.startswith("/"):
            continue
        shared_params = item.get("parameters") or []
        operations = [(m, item[m]) for m in METHODS if isinstance(item.get(m), dict)]
        extra = item.get("additionalOperations")  # OpenAPI 3.2
        if isinstance(extra, dict):
            operations += [(str(m), op) for m, op in extra.items() if isinstance(op, dict)]
        for method, op in operations:
            count += 1
            if count > MAX_OPERATIONS:
                result.warn(f"more than {MAX_OPERATIONS} operations; the rest were ignored")
                break
            params: dict[tuple[str, str], ParameterSpec] = {}
            req_types: list[str] = list(op.get("consumes") or global_consumes) if version == "2.0" else []
            req_schema: dict[str, Any] | None = None
            for p in [*shared_params, *(op.get("parameters") or [])][:300]:
                p = res.deref(p)
                if not isinstance(p, dict) or not isinstance(p.get("name"), str):
                    continue
                where = str(p.get("in", ""))
                if where == "body":  # Swagger 2 body parameter is the request schema
                    req_schema = res.expand(p.get("schema"))
                    continue
                loc = _LOC.get(where)
                if loc is None:
                    continue
                schema = res.deref(p.get("schema")) if "schema" in p else p
                params[(p["name"], loc.value)] = ParameterSpec(
                    name=p["name"], location=loc, required=bool(p.get("required")) or loc is ParamLocation.PATH,
                    schema_type=_schema_type(schema), source=name,
                )  # fmt: skip
            body = res.deref(op.get("requestBody"))
            if isinstance(body, dict) and isinstance(body.get("content"), dict):
                for ctype, media in list(body["content"].items())[:20]:
                    req_types.append(str(ctype))
                    if req_schema is None and isinstance(media, dict) and "schema" in media:
                        req_schema = res.expand(media["schema"])
            if isinstance(req_schema, dict):
                for prop in list((req_schema.get("properties") or {}).keys())[:200]:
                    required = prop in (req_schema.get("required") or [])
                    ps = (req_schema["properties"] or {}).get(prop)
                    params.setdefault((str(prop), "body"), ParameterSpec(str(prop), ParamLocation.BODY, required,
                                                                         _schema_type(ps), source=name))  # fmt: skip
            resp_types: list[str] = list(op.get("produces") or global_produces) if version == "2.0" else []
            resp_schemas: dict[str, Any] = {}
            for status, r in list((op.get("responses") or {}).items())[:50]:
                r = res.deref(r)
                if not isinstance(r, dict):
                    continue
                if version == "2.0":
                    if "schema" in r:
                        resp_schemas[str(status)] = {"content_type": (resp_types or ["application/json"])[0],
                                                     "schema": res.expand(r["schema"])}  # fmt: skip
                else:
                    for ctype, media in list((r.get("content") or {}).items())[:10]:
                        resp_types.append(str(ctype))
                        if isinstance(media, dict) and "schema" in media and str(status) not in resp_schemas:
                            resp_schemas[str(status)] = {"content_type": str(ctype), "schema": res.expand(media["schema"])}
            security = op.get("security", global_security)
            auth: list[str] = []
            if isinstance(security, list):
                if any(isinstance(s, dict) and not s for s in security) or not security:
                    auth.append("none" if not security else "optional")
                for req in security:
                    if isinstance(req, dict):
                        for scheme_name in req:
                            sd = res.deref(schemes.get(scheme_name)) if isinstance(schemes, dict) else None
                            kind = sd.get("type", "unknown") if isinstance(sd, dict) else "unknown"
                            detail = sd.get("scheme") or sd.get("in") or "" if isinstance(sd, dict) else ""
                            auth.append(f"{scheme_name}:{kind}{':' + str(detail) if detail else ''}")
            for base in bases:
                result.events.append(DiscoveryEvent(
                    source=name, kind="endpoint", classification=Classification.SPEC_DEFINED,
                    url=base + raw_path, method=method.upper(), path_template=raw_path, api_type=ApiType.REST,
                    parameters=list(params.values()),
                    request_content_types=list(dict.fromkeys(req_types)),
                    response_content_types=list(dict.fromkeys(resp_types)),
                    request_schema=req_schema if isinstance(req_schema, dict) else None,
                    response_schemas=resp_schemas or None, auth=list(dict.fromkeys(auth)),
                    deprecated=bool(op.get("deprecated")),
                    spec_ref=f"{name}#/paths/{raw_path.replace('~', '~0').replace('/', '~1')}/{method}",
                    raw={"operation_id": op.get("operationId"), "summary": str(op.get("summary") or "")[:300],
                         "tags": [str(t) for t in (op.get("tags") or [])][:20], "server_base": base},
                ))  # fmt: skip
    if res.remote_refs:
        result.warn(f"{len(res.remote_refs)} remote $ref(s) were NOT resolved (remote resolution is disabled): "
                    + ", ".join(sorted(res.remote_refs)[:5]))  # fmt: skip
    info = as_dict(doc.get("info"))
    result.meta = {
        "spec_version": version, "title": str(info.get("title", ""))[:200], "api_version": str(info.get("version", ""))[:50],
        "declared_servers": declared, "bases_used": bases, "operations": count,
        "security_schemes": {str(k): (res.deref(v).get("type") if isinstance(res.deref(v), dict) else None)
                             for k, v in (schemes.items() if isinstance(schemes, dict) else [])},
        "ref_expansions": res.expansions, "remote_refs": sorted(res.remote_refs)[:50],
    }  # fmt: skip
    return result
