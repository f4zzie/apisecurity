import asyncio
from pathlib import Path

from sqlalchemy import func, select

from apisec.domain.enums import Classification as C
from apisec.domain.events import DiscoveryEvent
from apisec.domain.scope import ScopePolicy, make_rule
from apisec.engine.pipeline import ingest_events
from apisec.engine.validation import EndpointValidator
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.broker import AuthMaterial, RequestBroker
from apisec.infrastructure.net.limits import Limits
from apisec.recon.importers import import_document

FX = Path(__file__).parents[1] / "fixtures" / "imports"
POLICY = ScopePolicy(
    rules=(make_rule("include", "domain", "api.example.com"), make_rule("exclude", "url_prefix", "https://api.example.com/v1/admin"))
)


def url(source, u, cls=C.OBSERVED, method=None, **kw):
    return DiscoveryEvent(source=source, kind="url", classification=cls, url=u, method=method, **kw)


def eps(s):
    return {(e.method, e.path_template): e for e in s.scalars(select(m.Endpoint))}


def test_merge_keeps_every_observation_and_provenance(db, project):
    events = [
        url("gau", "https://api.example.com/v1/users/101?expand=orders&token=SECRETTOKENVALUE1", C.HISTORICAL),
        url("katana", "HTTPS://API.EXAMPLE.COM:443/v1/users/102#frag", C.OBSERVED, "GET"),
        url("apisec-js", "https://api.example.com/v1/users/103", C.JAVASCRIPT_REFERENCE),
        url("katana", "https://api.example.com/v1/users/me", C.OBSERVED, "GET"),
        url("katana", "https://api.example.com/v1/users/102", C.OBSERVED, "POST"),
        url("ffuf", "https://api.example.com/v1/backup", C.GUESSED, "GET"),
        url("gau", "https://evil.example.net/x", C.HISTORICAL),
        url("gau", "https://api.example.com/v1/admin/keys", C.HISTORICAL),
        url("gau", "ht!tp://bad url", C.HISTORICAL),
    ]
    with db.session_scope() as s:
        stats = ingest_events(s, project, None, POLICY, events)
        assert (stats.events, stats.out_of_scope, stats.invalid) == (9, 2, 1)
        e = eps(s)
        assert set(e) == {
            ("GET", "/v1/users/{id}"),
            ("GET", "/v1/users/me"),
            ("POST", "/v1/users/{id}"),
            ("GET", "/v1/backup"),
        }  # path evidence applies to every method
        users = e[("GET", "/v1/users/{id}")]
        assert users.sources == ["apisec-js", "gau", "katana"] and users.template_evidence == "sibling_values"
        assert users.classification == "observed" and users.validation_state == "unvalidated"
        assert users.confidence == 0.95 and any("3 independent" in f for f in users.confidence_factors)
        obs = s.scalars(select(m.EndpointObservation).where(m.EndpointObservation.endpoint_id == users.id)).all()
        assert sorted(o.classification for o in obs) == ["historical", "javascript_reference", "observed"]
        assert all(o.discovery_event_id for o in obs)
        params = {(p.name, p.location): p for p in users.parameters}
        assert set(params) == {("expand", "query"), ("token", "query"), ("id", "path")}
        assert params[("token", "query")].value_classes == ["string"]
        guess = e[("GET", "/v1/backup")]
        assert guess.classification == "guessed" and guess.confidence == 0.1
        # raw events are all kept (including out-of-scope and invalid), secrets in URLs are not
        assert s.scalar(select(func.count()).select_from(m.DiscoveryEvent)) == 9
        dump = repr([(d.url, d.payload) for d in s.scalars(select(m.DiscoveryEvent))] + [o.original_url + o.query for o in obs])
        assert "SECRETTOKENVALUE1" not in dump and "expand=orders" in dump
        assert s.scalar(select(func.count()).select_from(m.Asset).where(m.Asset.host == "api.example.com")) == 1


def test_later_scan_folds_literal_endpoint_into_template_without_losing_history(db, project):
    with db.session_scope() as s:
        ingest_events(s, project, None, POLICY, [url("gau", "https://api.example.com/items/7", C.HISTORICAL)])
        assert set(eps(s)) == {("GET", "/items/7")}
    with db.session_scope() as s:
        ingest_events(s, project, None, POLICY, [url("katana", "https://api.example.com/items/9", C.OBSERVED, "GET")])
        e = eps(s)
        assert set(e) == {("GET", "/items/{id}")}
        ep = e[("GET", "/items/{id}")]
        assert ep.sources == ["gau", "katana"]
        assert s.scalar(select(func.count()).select_from(m.EndpointObservation).where(m.EndpointObservation.endpoint_id == ep.id)) == 2


def test_openapi_import_merges_with_observed_traffic(db, project):
    spec = import_document("openapi", (FX / "petstore-3.1.yaml").read_bytes())
    har = import_document("har", (FX / "traffic.har").read_bytes())
    with db.session_scope() as s:
        stats = ingest_events(s, project, None, POLICY, spec.events + har.events)
        assert stats.out_of_scope == 10 + 1  # two undeclared-scope servers x 5 operations, plus the CDN entry
        e = eps(s)
        get_user = e[("GET", "/v1/users/{userId}")]
        assert get_user.sources == ["har", "openapi"] and get_user.template_evidence == "spec"
        assert get_user.classification == "observed" and get_user.source_classification == "observed"
        assert get_user.auth_requirements == ["bearer", "bearer:http:bearer"] and get_user.spec_ref.startswith("openapi#/paths/")
        assert get_user.example_path == "/v1/users/42"
        names = {(p.name, p.location, p.required) for p in get_user.parameters}
        assert ("userId", "path", True) in names and ("expand", "query", False) in names and ("X-Trace-Id", "header", False) in names
        assert e[("DELETE", "/v1/users/{userId}")].deprecated and e[("DELETE", "/v1/users/{userId}")].classification == "spec_defined"
        assert s.scalar(select(func.count()).select_from(m.ResponseSchema).where(m.ResponseSchema.endpoint_id == get_user.id)) == 1
        assert s.scalar(select(func.count()).select_from(m.RequestSchema)) == 1
        assert not any("staging.internal" in x.host for x in e.values())
        assert e[("POST", "/v1/login")].method_assumed is False


def test_validation_states_wildcards_and_guesses(db, project, lab, lab_policy):
    base = lab.url
    events = [
        url("crawler", f"{base}/api/v1/health", C.OBSERVED, "GET"),
        url("gau", f"{base}/api/v1/gone", C.HISTORICAL),
        url("ffuf", f"{base}/wild/anything", C.GUESSED, "GET"),
        url("ffuf", f"{base}/api/v1/items", C.GUESSED, "GET"),
        url("apisec-js", f"{base}/api/v1/me", C.JAVASCRIPT_REFERENCE),
        url("apisec-js", f"{base}/api/v1/login", C.JAVASCRIPT_REFERENCE, "POST"),
        url("apisec-js", f"{base}/api/v1/login", C.JAVASCRIPT_REFERENCE, "GET"),
        url("crawler", f"{base}/redirect/out", C.OBSERVED, "GET"),
    ]
    auth = {"user_a": AuthMaterial("user_a", headers={"Authorization": "Bearer token-user-a"})}

    async def go():
        with db.session_scope() as s:
            ingest_events(s, project, None, lab_policy, events)
            async with RequestBroker(lab_policy, Limits(global_rps=500, per_host_rps=500)) as broker:
                v = EndpointValidator(s, broker, project, None, auth)
                await v.validate_all()
            return {
                (e.method, e.path_template): (e.validation_state, e.classification, e.source_classification, e.confidence)
                for e in s.scalars(select(m.Endpoint))
            }, dict(v.counts)

    states, counts = asyncio.run(go())
    assert states[("GET", "/api/v1/health")][:2] == ("live", "validated")
    assert states[("GET", "/api/v1/gone")] == ("not_found", "historical", "historical", 0.15)
    assert states[("GET", "/wild/anything")][0] == "wildcard_suspected" and states[("GET", "/wild/anything")][1] == "guessed"
    assert states[("GET", "/api/v1/items")] == ("live", "validated", "guessed", 0.95)  # origin stays visible
    assert states[("GET", "/api/v1/me")][0] == "auth_required"
    assert states[("POST", "/api/v1/login")][0] == "unvalidated"  # state-changing: never probed
    assert states[("GET", "/api/v1/login")][0] == "method_not_allowed"
    assert states[("GET", "/redirect/out")][0] == "live"
    assert not any(p.startswith("POST") for p in lab.state["paths"])
    assert counts["live"] == 3
