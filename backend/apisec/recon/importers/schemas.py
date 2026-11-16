"""GraphQL (SDL or introspection JSON) and gRPC (.proto) imports."""

from __future__ import annotations

import re
from typing import Any

from apisec.domain.enums import ApiType, Classification, ParamLocation
from apisec.domain.errors import UnsafeDocument
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.importers.result import ImportResult
from apisec.recon.importers.safeload import check_size, load_json

_SDL_TYPE = re.compile(r"\b(?:extend\s+)?type\s+(\w+)[^{]*\{([^}]*)\}", re.S)
_SDL_FIELD = re.compile(r"(\w+)\s*(?:\(([^)]*)\))?\s*:\s*\[*\w+[!\]]*")
_SDL_SCHEMA = re.compile(r"\bschema\s*\{([^}]*)\}", re.S)


def _gql_events(ops: dict[str, list[tuple[str, list[str]]]], endpoint_url: str, name: str) -> list[DiscoveryEvent]:
    events = []
    for kind, fields in ops.items():
        for field_name, args in fields[:5000]:
            events.append(DiscoveryEvent(
                source=name, kind="endpoint", classification=Classification.SPEC_DEFINED, url=endpoint_url,
                method="POST", api_type=ApiType.GRAPHQL, request_content_types=["application/json"],
                parameters=[ParameterSpec(a, ParamLocation.BODY, source=name) for a in args[:100]],
                raw={"graphql_operation": kind, "graphql_field": field_name},
            ))  # fmt: skip
    return events


def parse_introspection(doc: Any) -> dict[str, list[tuple[str, list[str]]]]:
    schema = doc.get("data", doc).get("__schema") if isinstance(doc, dict) and isinstance(doc.get("data", doc), dict) else None
    if not isinstance(schema, dict):
        raise UnsafeDocument("not a GraphQL introspection result (missing __schema)")
    roots = {k: (schema.get(f"{k}Type") or {}).get("name") for k in ("query", "mutation", "subscription")}
    ops: dict[str, list[tuple[str, list[str]]]] = {"query": [], "mutation": [], "subscription": []}
    for t in schema.get("types") or []:
        if not isinstance(t, dict):
            continue
        for kind, root in roots.items():
            if root and t.get("name") == root:
                for f in t.get("fields") or []:
                    if isinstance(f, dict) and isinstance(f.get("name"), str):
                        ops[kind].append((f["name"], [str(a.get("name")) for a in f.get("args") or [] if isinstance(a, dict)]))
    return ops


def import_graphql(data: bytes, endpoint_url: str, name: str = "graphql-schema") -> ImportResult:
    check_size(data)
    result = ImportResult(kind="graphql")
    if data.lstrip()[:1] == b"{":
        ops = parse_introspection(load_json(data))
        fmt = "introspection"
    else:
        text = re.sub(r'"""[\s\S]*?"""|#[^\n]*', "", data.decode("utf-8", "replace"))
        roots = {"query": "Query", "mutation": "Mutation", "subscription": "Subscription"}
        m = _SDL_SCHEMA.search(text)
        if m:
            for kind, tname in re.findall(r"(query|mutation|subscription)\s*:\s*(\w+)", m.group(1)):
                roots[kind] = tname
        ops = {"query": [], "mutation": [], "subscription": []}
        for tname, body in _SDL_TYPE.findall(text):
            for kind, root in roots.items():
                if tname == root:
                    for fname, args in _SDL_FIELD.findall(body):
                        ops[kind].append((fname, re.findall(r"(\w+)\s*:", args)))
        fmt = "sdl"
        if not any(ops.values()):
            raise UnsafeDocument("no Query/Mutation/Subscription root type found in the GraphQL SDL")
    result.events = _gql_events(ops, endpoint_url, name)
    result.meta = {"format": fmt, **{k: len(v) for k, v in ops.items()}}
    return result


_PROTO_PKG = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)
_PROTO_SVC_HEAD = re.compile(r"\bservice\s+(\w+)\s*\{")


def _services(text: str) -> list[tuple[str, str]]:
    """Brace-matched service bodies (rpc option blocks nest to arbitrary depth)."""
    out = []
    for m in _PROTO_SVC_HEAD.finditer(text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out.append((m.group(1), text[m.end() : i - 1]))
    return out


_PROTO_RPC = re.compile(r"\brpc\s+(\w+)\s*\(\s*(stream\s+)?([\w.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([\w.]+)\s*\)")
_PROTO_HTTP = re.compile(r"\b(get|post|put|patch|delete)\s*:\s*\"([^\"]+)\"")


def import_proto(data: bytes, base_url: str, name: str = "grpc-proto") -> ImportResult:
    """Parse service definitions from a .proto file. `import` statements are not followed."""
    check_size(data, 5 * 1024 * 1024)
    text = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", data.decode("utf-8", "replace"))
    pkg = (_PROTO_PKG.search(text) or [None, ""])[1]
    result = ImportResult(kind="grpc")
    base = base_url.rstrip("/")
    services = _services(text)
    for svc, body in services:
        full = f"{pkg}.{svc}" if pkg else svc
        for m in _PROTO_RPC.finditer(body):
            rpc, cstream, req, sstream, resp = m.groups()
            result.events.append(DiscoveryEvent(
                source=name, kind="endpoint", classification=Classification.SPEC_DEFINED,
                url=f"{base}/{full}/{rpc}", method="POST", api_type=ApiType.GRPC,
                request_content_types=["application/grpc"], response_content_types=["application/grpc"],
                raw={"grpc_service": full, "grpc_method": rpc, "request_type": req, "response_type": resp,
                     "client_streaming": bool(cstream), "server_streaming": bool(sstream)},
            ))  # fmt: skip
            # google.api.http annotations expose the same RPC over REST (grpc-gateway / transcoding)
            tail = body[m.end() : m.end() + 600]
            block = tail.split("rpc ")[0]
            for verb, path in _PROTO_HTTP.findall(block):
                result.events.append(DiscoveryEvent(
                    source=name, kind="endpoint", classification=Classification.SPEC_DEFINED, url=base + path,
                    method=verb.upper(), path_template=path, api_type=ApiType.REST,
                    raw={"grpc_service": full, "grpc_method": rpc, "transcoded": True},
                ))  # fmt: skip
    if not result.events:
        raise UnsafeDocument("no gRPC service definitions found in the .proto file")
    if re.search(r"^\s*import\s+", text, re.M):
        result.warn("proto `import` statements were not followed; import those files separately if needed")
    result.meta = {"package": pkg, "services": len(services), "methods": len(result.events)}
    return result
