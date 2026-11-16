import pytest

from apisec.domain.coverage import CoverageInput, EndpointFacts, ExecutionFacts, compute_coverage
from apisec.domain.enums import Classification as C
from apisec.domain.enums import FindingStatus as S
from apisec.domain.enums import TestOutcome as O
from apisec.domain.enums import ValidationState as V
from apisec.domain.errors import Conflict
from apisec.domain.events import classify_value
from apisec.domain.findings import finding_fingerprint, status_on_redetection, transition
from apisec.domain.redaction import REDACTED, Redactor

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def test_headers_and_tokens():
    r = Redactor()
    h = r.headers({"Authorization": f"Bearer {JWT}", "Cookie": "sid=abc", "X-Api-Key": "k", "Accept": "*/*"})
    assert h == {"Authorization": REDACTED, "Cookie": REDACTED, "X-Api-Key": REDACTED, "Accept": "*/*"}
    assert JWT not in r.text(f"token is {JWT} ok")


def test_body_json_and_text():
    r = Redactor()
    out = r.body('{"user":"bob","password":"hunter22","nested":{"api_key":"abcd1234","n":1},"email":"a@b.io"}')
    assert "hunter22" not in out and "abcd1234" not in out and "a@b.io" not in out and '"bob"' in out
    out = r.body("password=hunter22&x=1\nAKIAABCDEFGHIJKLMNOP\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----")
    assert "hunter22" not in out and "AKIA" not in out and "MIIE" not in out and "x=1" in out


def test_known_secrets_url_and_pii():
    r = Redactor(known_secrets=("s3cr3t-value",), pii=("email", "credit_card", "us_ssn", "phone"))
    assert "s3cr3t-value" not in r.text("echo s3cr3t-value back")
    assert r.url("https://u:p@h.io/x?token=abc&q=1#f") == "https://h.io/x?token=[REDACTED]&q=1"
    t = r.text("card 4111 1111 1111 1111, not card 1234 5678 9012 3456, ssn 078-05-1120, +44 20 7946 0958")
    assert "4111" not in t and "1234 5678 9012 3456" in t and "078-05" not in t and "7946" not in t
    assert r.counts["credit_card"] == 1


def test_lifecycle():
    assert transition(S.OPEN, S.TRIAGED) is S.TRIAGED
    assert transition(S.FIXED, S.REGRESSED) is S.REGRESSED
    with pytest.raises(Conflict):
        transition(S.FALSE_POSITIVE, S.FIXED)
    with pytest.raises(Conflict):
        transition(S.OPEN, S.REGRESSED)
    assert status_on_redetection(S.FIXED) is S.REGRESSED
    assert status_on_redetection(S.FALSE_POSITIVE) is S.FALSE_POSITIVE
    assert status_on_redetection(S.SUPPRESSED) is S.SUPPRESSED


def test_fingerprint_is_deterministic_and_discriminating():
    a = finding_fingerprint("p", "cors.wildcard", "get", "API.x.io", "/u/{id}")
    assert a == finding_fingerprint("p", "cors.wildcard", "GET", "api.x.io", "/u/{id}")
    assert a != finding_fingerprint("p", "cors.wildcard", "POST", "api.x.io", "/u/{id}")
    assert a != finding_fingerprint("p", "cors.wildcard", "GET", "api.x.io", "/u/{id}", identity_context="user_a>user_b")


def test_classify_value_never_returns_value():
    assert classify_value("123") == "integer" and classify_value("a@b.io") == "email"
    assert classify_value("hello") == "string" and classify_value("") == "empty"


def test_coverage_does_not_inflate():
    eps = [
        EndpointFacts("1", "GET", C.OBSERVED, V.LIVE, frozenset({"katana", "har"})),
        EndpointFacts("2", "GET", C.GUESSED, V.UNVALIDATED, frozenset({"ffuf"})),
        EndpointFacts("3", "POST", C.HISTORICAL, V.NOT_FOUND, frozenset({"gau"})),
    ]
    ex = [
        ExecutionFacts("1", "t1", "API8:2023", O.PASSED),
        ExecutionFacts("1", "t2", "API1:2023", O.NOT_APPLICABLE),
        ExecutionFacts("2", "t1", "API8:2023", O.SKIPPED),
        ExecutionFacts("1", "t3", "API8:2023", O.CANDIDATE, "user_a"),
    ]
    c = compute_coverage(
        CoverageInput(1, eps, ex, {"katana": "completed", "gau": "unavailable", "ffuf": "failed"}, ["user_a", "user_b"], 40, 100)
    )
    assert c["endpoints_validated"] == 1 and c["endpoints_tested"] == 1
    assert c["unique_endpoints_per_source"] == {"ffuf": 1, "gau": 1}
    assert c["tests"]["applicable"] == 2 and c["tests"]["skipped"] == 1 and c["tests"]["not_applicable"] == 1
    assert c["findings"] == {"confirmed": 0, "candidates": 1}
    assert c["auth_contexts"]["exercised"] == ["user_a"]
    assert c["adapters_unavailable"] == ["gau"] and "ffuf" in c["adapter_failures"]
    assert any("never validated" in line for line in c["limitations"])


def test_redaction_is_linear_on_long_unbroken_input():
    """Target-controlled bodies must not stall a worker: 64 KB used to take minutes."""
    import time

    from apisec.domain.redaction import REDACTED, Redactor

    r = Redactor()
    start = time.monotonic()
    for body in ("a" * 65536, "token" * 13000, "password_" * 7000, "-" * 65536, "A1b2" * 16000):
        r.text(body)
    assert time.monotonic() - start < 5
    assert r.text("my_api_key_v2 = abcd1234efgh") == f"my_api_key_v2 = {REDACTED}"
    assert r.text('{"user_password": "hunter2hunter2"}') == f'{{"user_password": "{REDACTED}"}}'
    assert r.text("x-access-key: AAAA1111BBBB") == f"x-access-key: {REDACTED}"
