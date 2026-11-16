import pytest

from apisec.domain.confidence import endpoint_confidence, strongest
from apisec.domain.enums import Classification as C
from apisec.domain.enums import ValidationState as V
from apisec.domain.templates import infer_templates, match_template, normalize_placeholders
from apisec.domain.urls import UrlError, normalize_path, normalize_url


@pytest.mark.parametrize(
    "raw,canonical",
    [
        ("HTTP://Example.COM:80/a/../b/./c?x=1#f", "http://example.com/b/c"),
        ("https://example.com:443", "https://example.com/"),
        ("https://example.com:8443/a//b/", "https://example.com:8443/a//b/"),
        ("https://EXAMPLE.com/%7Euser/%2fetc", "https://example.com/~user/%2Fetc"),
        ("https://bücher.example/ä", "https://xn--bcher-kva.example/%C3%A4"),
        ("https://example.com/a/%2e%2e/b", "https://example.com/b"),
        ("https://example.com/../../x", "https://example.com/x"),
        ("https://[2001:DB8::1]:443/x", "https://[2001:db8::1]/x"),
        ("https://example.com./x", "https://example.com/x"),
    ],
)
def test_normalize(raw, canonical):
    n = normalize_url(raw)
    assert n.canonical == canonical
    assert n.original == raw


def test_query_preserved_in_order_and_fragment_dropped():
    n = normalize_url("https://e.com/s?b=2&a=1&a=&flag#top")
    assert n.query == "b=2&a=1&a=&flag"
    assert n.query_params == [("b", "2"), ("a", "1"), ("a", ""), ("flag", "")]
    assert "#" not in n.canonical_with_query


@pytest.mark.parametrize(
    "bad",
    [
        "javascript:alert(1)",
        "//x",
        "http://",
        "http://a b/",
        "http://x:99999/",
        "http://ex%00ample.com/",
        "http://a\\b/",
        "http://a/\nb",
        "x" * 9000,
    ],
)
def test_rejects(bad):
    with pytest.raises(UrlError):
        normalize_url(bad)


def test_path_traversal_cannot_escape_root():
    assert normalize_path("/a/../../../etc/passwd") == "/etc/passwd"
    assert normalize_path("/a/..") == "/"
    assert normalize_path("/a/b/..") == "/a/"


def test_single_integer_is_not_templated():
    r = infer_templates(["/users/123"])
    assert r["/users/123"].template == "/users/123" and r["/users/123"].evidence == "none"


def test_sibling_values_are_templated():
    r = infer_templates(["/users/123/orders", "/users/456/orders", "/users/me/orders"])
    assert r["/users/123/orders"].template == "/users/{id}/orders"
    assert r["/users/123/orders"].evidence == "sibling_values"
    assert r["/users/me/orders"].template == "/users/me/orders"


def test_uuid_and_versions():
    r = infer_templates(["/v1/items/3fa85f64-5717-4562-b3fc-2c963f66afa6", "/v2/items"])
    assert r["/v1/items/3fa85f64-5717-4562-b3fc-2c963f66afa6"].template == "/v1/items/{uuid}"
    assert r["/v2/items"].template == "/v2/items"


def test_spec_templates_take_priority_and_multiple_ids():
    r = infer_templates(["/pets/7", "/a/1/b/2", "/a/3/b/4"], known_templates=["/pets/{petId}", "/pets/mine"])
    assert r["/pets/7"].template == "/pets/{petId}" and r["/pets/7"].evidence == "spec"
    assert r["/a/1/b/2"].template == "/a/{id}/b/{id2}"
    assert match_template("/pets/mine", ["/pets/{petId}", "/pets/mine"]) == "/pets/mine"


def test_placeholder_styles():
    assert normalize_placeholders("/u/:id/x/<name>") == "/u/{id}/x/{name}"


def test_confidence_is_explainable_and_guess_never_validated():
    assert strongest([C.GUESSED, C.HISTORICAL]) is C.HISTORICAL
    r = endpoint_confidence([C.JAVASCRIPT_REFERENCE, C.HISTORICAL], 2, V.UNVALIDATED)
    assert r.score == 0.45 and any("not validated" in f for f in r.factors)
    assert endpoint_confidence([C.GUESSED], 1, V.NOT_FOUND).score <= 0.15
    assert endpoint_confidence([C.GUESSED], 1, V.WILDCARD_SUSPECTED).score <= 0.3
    assert endpoint_confidence([C.GUESSED], 1, V.LIVE).score == 0.95
