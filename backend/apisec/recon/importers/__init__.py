"""Document importers. Each returns an ImportResult of DiscoveryEvents; none performs I/O."""

from __future__ import annotations

from apisec.domain.errors import ValidationFailed
from apisec.recon.importers.openapi import import_openapi
from apisec.recon.importers.postman import import_postman
from apisec.recon.importers.result import ImportResult
from apisec.recon.importers.schemas import import_graphql, import_proto
from apisec.recon.importers.traffic import import_burp, import_caido, import_har, import_mitmproxy

IMPORT_KINDS = {
    "openapi": "spec_import", "postman": "spec_import", "graphql": "spec_import", "grpc": "spec_import",
    "har": "proxy_import", "burp": "proxy_import", "caido": "proxy_import", "mitmproxy": "proxy_import",
}  # fmt: skip


def import_document(kind: str, data: bytes, base_url: str | None = None, name: str | None = None) -> ImportResult:
    source = name or kind
    if kind == "openapi":
        return import_openapi(data, base_url, source)
    if kind == "postman":
        return import_postman(data, base_url, source)
    if kind == "har":
        return import_har(data, source)
    if kind == "burp":
        return import_burp(data, source)
    if kind == "caido":
        return import_caido(data, source)
    if kind == "mitmproxy":
        return import_mitmproxy(data, source)
    if kind in ("graphql", "grpc"):
        if not base_url:
            raise ValidationFailed(f"{kind} import needs the endpoint/base URL the schema belongs to")
        return import_graphql(data, base_url, source) if kind == "graphql" else import_proto(data, base_url, source)
    raise ValidationFailed(f"unknown import kind {kind!r}; expected one of {sorted(IMPORT_KINDS)}")


__all__ = ["IMPORT_KINDS", "ImportResult", "import_document"]
