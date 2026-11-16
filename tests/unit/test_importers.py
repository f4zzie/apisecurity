import json
from pathlib import Path

import pytest

from apisec.domain.enums import Classification
from apisec.domain.errors import UnsafeDocument, ValidationFailed
from apisec.recon.importers import import_document
from apisec.recon.importers.safeload import load_json, load_yaml

FX = Path(__file__).parents[1] / "fixtures" / "imports"


def load(kind, file, **kw):
    return import_document(kind, (FX / file).read_bytes(), **kw)


def by(result, method, suffix):
    return next(e for e in result.events if e.method == method and e.url.endswith(suffix))


def test_openapi_31_paths_params_schemas_security():
    r = load("openapi", "petstore-3.1.yaml")
    assert r.meta["spec_version"] == "3.1" and r.meta["operations"] == 5
    assert r.meta["declared_servers"] == ["https://api.example.com/v1", "https://staging.internal.example.net/v1", "https://eu.example.com"]
    assert len(r.events) == 15  # each operation once per declared server; scope decides later
    get = by(r, "GET", "api.example.com/v1/users/{userId}")
    assert get.classification is Classification.SPEC_DEFINED and get.path_template == "/users/{userId}"
    names = {(p.name, p.location.value, p.required) for p in get.parameters}
    assert names == {("userId", "path", True), ("expand", "query", False), ("X-Trace-Id", "header", False)}
    assert get.auth == ["bearer:http:bearer"] and get.response_content_types == ["application/json"]
    schema = get.response_schemas["200"]["schema"]
    assert schema["properties"]["manager"] == {"x-apisec-ref-cycle": "#/components/schemas/User"}
    assert by(r, "DELETE", "api.example.com/v1/users/{userId}").deprecated
    post = by(r, "POST", "api.example.com/v1/users")
    assert post.auth == ["none"] and {p.name for p in post.parameters} == {"name", "email"}
    assert next(p for p in post.parameters if p.name == "name").required
    assert any("remote $ref" in w for w in r.warnings) and r.meta["remote_refs"] == ["https://evil.invalid/schema.json#/X"]


def test_openapi_base_url_override_limits_servers():
    r = load("openapi", "petstore-3.1.yaml", base_url="http://127.0.0.1:9000/")
    assert {e.raw["server_base"] for e in r.events} == {"http://127.0.0.1:9000"}


def test_swagger_2_and_openapi_32():
    r = load("openapi", "swagger-2.0.json")
    assert r.meta["spec_version"] == "2.0"
    put = by(r, "PUT", "https://legacy.example.com/api/orders/{id}")
    assert {p.name for p in put.parameters} == {"id", "item", "qty"} and put.request_schema["required"] == ["item"]
    assert put.auth == ["key:apiKey:header"] and put.request_content_types == ["application/json"]
    assert any(e.url.startswith("http://legacy") for e in r.events)
    r = load("openapi", "openapi-3.2.json")
    assert {e.method for e in r.events} == {"QUERY", "PURGE"} and r.meta["spec_version"] == "3.2"


@pytest.mark.parametrize("doc", [b'{"openapi":"4.0.0","paths":{}}', b'{"paths":{}}', b"[1,2]", b'{"openapi":"3.0.0","paths":{"/x":{}}}'])
def test_openapi_rejects_unsupported(doc):
    with pytest.raises(UnsafeDocument):
        import_document("openapi", doc)


def test_ref_bomb_is_bounded(monkeypatch):
    schemas = {
        f"S{i}": {"type": "object", "properties": {f"p{j}": {"$ref": f"#/components/schemas/S{i + 1}"} for j in range(12)}}
        for i in range(12)
    }
    schemas["S12"] = {"type": "string"}
    doc = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://a.example.com"}],
        "paths": {
            "/x": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/S0"}}}}}}}
        },
        "components": {"schemas": schemas},
    }
    r = import_document("openapi", json.dumps(doc).encode())  # depth cap keeps the fan-out small
    assert r.meta["ref_expansions"] < 5000
    monkeypatch.setattr("apisec.recon.importers.openapi.MAX_REF_EXPANSIONS", 50)
    with pytest.raises(UnsafeDocument, match="expansions"):
        import_document("openapi", json.dumps(doc).encode())


def test_unsafe_yaml_and_bounds():
    with pytest.raises(UnsafeDocument):
        load_yaml(b"!!python/object/apply:os.system ['touch /tmp/apisec-yaml-pwned']")
    assert not Path("/tmp/apisec-yaml-pwned").exists()
    bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"n{i}: &n{i} [{','.join(['*' + ('a' if i == 0 else f'n{i - 1}')] * 9)}]\n" for i in range(30)
    )
    with pytest.raises(UnsafeDocument, match="aliases"):
        load_yaml(bomb.encode())
    with pytest.raises(UnsafeDocument, match="nesting"):
        load_json(b"[" * 200 + b"]" * 200)
    with pytest.raises(UnsafeDocument):
        load_json(b"[" * 100000 + b"]" * 100000)
    with pytest.raises(UnsafeDocument, match="limit"):
        load_json(b" " * (21 * 1024 * 1024))


def test_postman_scripts_inert_and_secrets_not_copied():
    r = load("postman", "collection.postman.json")
    assert not Path("/tmp/apisec-postman-pwned").exists()
    assert r.meta["scripts_ignored"] == 2 and r.meta["unresolved"] == 1 and len(r.events) == 2
    get = by(r, "GET", "/v1/users/:userId?expand=orders")
    assert get.path_template == "/v1/users/{userId}" and get.auth == ["bearer"]
    assert {(p.name, p.location.value) for p in get.parameters} == {("expand", "query"), ("userId", "path"), ("X-Tenant", "header")}
    blob = repr(r.events)
    assert "SECRET-POSTMAN-TOKEN" not in blob and "hunter2secret" not in blob
    assert {p.name for p in by(r, "POST", "/v1/users").parameters} == {"name", "password"}


def test_har_preserves_timestamps_and_drops_credentials():
    r = load("har", "traffic.har")
    assert r.meta == {"entries": 4, "imported": 3, "creator": "Firefox"}
    first = r.events[0]
    assert first.classification is Classification.OBSERVED and first.status_code == 200
    assert first.source_timestamp.isoformat() == "2026-03-01T10:00:00+00:00" and first.auth == ["bearer"]
    assert {(p.name, p.example_class) for p in first.parameters if p.location.value == "query"} == {
        ("expand", "string"),
        ("token", "string"),
    }
    blob = repr([(e.parameters, e.raw, e.auth) for e in r.events])
    assert "SECRET-HAR-BEARER" not in blob and "SECRET-HAR-PASSWORD" not in blob
    assert {p.name for p in r.events[1].parameters} == {"username", "password"}


def test_burp_items_issues_and_xxe():
    r = load("burp", "burp-items.xml")
    e = r.events[0]
    assert (e.method, e.status_code, e.auth) == ("POST", 201, ["cookie"])
    assert {(p.name, p.location.value) for p in e.parameters} == {("dry", "query"), ("X-Shop", "header"), ("item", "body"), ("qty", "body")}
    assert e.source_timestamp is not None and "SECRET-BURP-COOKIE" not in repr(e)
    r = load("burp", "burp-issues.xml")
    assert r.findings[0]["severity"] == "high" and r.findings[0]["url"] == "https://api.example.com/v1/users"
    with pytest.raises(UnsafeDocument, match=r"entity|DTD"):
        load("burp", "xxe.xml")


def test_caido_and_mitmproxy():
    r = load("caido", "caido.json")
    assert r.events[0].url == "https://api.example.com/v1/me" and r.events[0].auth == ["bearer"]
    assert r.events[0].source_timestamp.year == 2026 and "SECRET-CAIDO" not in repr(r.events)
    r = load("mitmproxy", "flows.mitm")
    e = r.events[0]
    assert e.url == "https://api.example.com/v1/items?limit=5" and e.status_code == 200 and e.auth == ["bearer"]
    assert e.response_content_types == ["application/json"] and "SECRET-MITM" not in repr(e)
    with pytest.raises(UnsafeDocument):
        import_document("mitmproxy", b"this is not a flow file")


def test_graphql_and_proto():
    r = load("graphql", "schema.graphql", base_url="https://api.example.com/graphql")
    assert r.meta == {"format": "sdl", "query": 2, "mutation": 1, "subscription": 0}
    orders = next(e for e in r.events if e.raw["graphql_field"] == "orders")
    assert [p.name for p in orders.parameters] == ["first", "after"] and orders.api_type.value == "graphql"
    intro = {
        "data": {
            "__schema": {
                "queryType": {"name": "Q"},
                "mutationType": None,
                "types": [{"name": "Q", "fields": [{"name": "me", "args": [{"name": "full"}]}]}],
            }
        }
    }
    r = import_document("graphql", json.dumps(intro).encode(), base_url="https://api.example.com/graphql")
    assert r.meta["format"] == "introspection" and r.events[0].raw["graphql_field"] == "me"
    r = load("grpc", "service.proto", base_url="https://grpc.example.com")
    urls = {(e.method, e.url) for e in r.events}
    assert ("POST", "https://grpc.example.com/shop.v1.Orders/GetOrder") in urls
    assert ("GET", "https://grpc.example.com/v1/orders/{id}") in urls
    assert next(e for e in r.events if e.raw.get("grpc_method") == "Watch" and not e.raw.get("transcoded")).raw["server_streaming"]
    assert any("import" in w for w in r.warnings)
    with pytest.raises(ValidationFailed):
        load("grpc", "service.proto")
    with pytest.raises(ValidationFailed):
        import_document("nope", b"{}")
