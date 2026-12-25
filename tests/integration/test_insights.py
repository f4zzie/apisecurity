"""Analysis of stored inventory: auth classes, drift, scan comparison, timeline, OWASP reference map."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from apisec.application import insights
from apisec.application import services as svc
from apisec.domain.errors import NotFound, ValidationFailed
from apisec.engine.validation import EndpointValidator
from apisec.infrastructure.db import models as m
from apisec.infrastructure.net.broker import AuthMaterial, BrokerResponse

HOST = "api.lab.test"


def endpoint(s, project_id, method, path, **kw):
    params = kw.pop("params", [])
    e = m.Endpoint(project_id=project_id, identity_key=f"{method}{path}{kw.get('host', HOST)}"[:64], method=method, scheme="https", port=443,
                   canonical_url=f"https://{HOST}{path}", original_url=f"https://{HOST}{path}", path_template=path,
                   **{"host": HOST, "classification": "observed", "sources": ["crawler"], **kw})  # fmt: skip
    e.parameters = [m.Parameter(name=n, location=loc, sources=src) for n, loc, src in params]
    s.add(e)
    s.flush()
    return e


def scan(s, project_id, observed, profile="standard", chash="a"):
    cfg = m.ScanConfig(project_id=project_id, config={"profile": profile}, config_hash=chash)
    s.add(cfg)
    s.flush()
    sc = m.Scan(project_id=project_id, config_id=cfg.id, profile=profile, status="completed")
    s.add(sc)
    s.flush()
    for e, source, status in observed:
        s.add(m.EndpointObservation(endpoint_id=e.id, scan_id=sc.id, source=source, classification="observed", status_code=status))
    s.flush()
    return sc


def test_auth_classes_come_from_recorded_evidence_only(db, project):
    live = {"validation_state": "live", "response_fingerprints": {"status": 200, "identity": None}}
    with db.session_scope() as s:
        made = {
            "unknown": endpoint(s, project, "GET", "/a"),
            "declared": endpoint(s, project, "GET", "/b", auth_requirements=["bearerAuth"]),
            "observed_required": endpoint(s, project, "GET", "/c", auth_requirements=["bearerAuth", "observed:required"]),
            "open": endpoint(s, project, "GET", "/d", **live),
            "declared_but_open": endpoint(s, project, "GET", "/e", auth_requirements=["bearerAuth"], **live),
        }
        # a 2xx that needed an identity, or a redirect, is not evidence of an open endpoint
        authed = endpoint(s, project, "GET", "/f", validation_state="live", response_fingerprints={"status": 200, "identity": "user_a"})
        redirect = endpoint(s, project, "GET", "/g", validation_state="live", response_fingerprints={"status": 302, "identity": None})
        for name, e in made.items():
            assert insights.auth_class(e) == name == svc.endpoint_dict(e)["auth_class"]
        assert insights.auth_class(authed) == insights.auth_class(redirect) == "unknown"
        p = svc.get_project(s, project)
        summary = insights.auth_summary(s, p)
        assert {c["key"]: c["count"] for c in summary["classes"]} == {
            "observed_required": 1,
            "declared_but_open": 1,
            "declared": 1,
            "open": 1,
            "unknown": 3,
        }
        assert [r["path_template"] for r in summary["review"]] == ["/e"]
        assert [e.path_template for e in svc.list_endpoints(s, p, auth="open")[1]] == ["/d"]
        assert insights.inventory_facets(s, p)["auth"]["unknown"] == 3


def test_structure_groups_by_resource_and_reports_shared_identifiers(db, project):
    with db.session_scope() as s:
        endpoint(s, project, "GET", "/api/v1/users/{id}", params=[("id", "path", [])])
        endpoint(s, project, "GET", "/api/v2/users")
        first = endpoint(s, project, "GET", "/api/v1/orders", params=[("user_id", "query", [])])
        endpoint(s, project, "POST", "/api/v1/orders")
        endpoint(s, project, "GET", "/api/v1/invoices", params=[("user_id", "query", []), ("paid", "query", [])])
        p = svc.get_project(s, project)
        out = insights.structure(s, p)
        assert {g["name"]: g["count"] for g in out["groups"]} == {"users": 2, "orders": 2, "invoices": 1}
        assert out["shared_identifiers"] == [{"identifier": "user_id", "groups": [f"{HOST}|invoices", f"{HOST}|orders"]}]
        assert [r["method"] for r in insights.related(s, p, first)] == ["POST"]


def test_compare_timeline_and_history(db, project):
    with db.session_scope() as s:
        a, b, c = (endpoint(s, project, "GET", x) for x in ("/a", "/b", "/c"))
        one = scan(s, project, [(a, "crawler", 200), (a, "apisec-validator", 200), (b, "crawler", None)])
        two = scan(s, project, [(a, "apisec-validator", 401), (c, "crawler", None)], profile="passive", chash="b")
        p = svc.get_project(s, project)
        d = insights.compare_scans(s, p, one, two)
        assert [x["path_template"] for x in d["added"]] == ["/c"] and [x["path_template"] for x in d["missing"]] == ["/b"]
        assert [(x["path_template"], x["status_before"], x["status_after"]) for x in d["status_changed"]] == [("/a", 200, 401)]
        assert len(d["caveats"]) == 2 and "not proof the endpoint was removed" in d["note"]
        t = insights.timeline(s, p)
        assert [(x["scan"]["id"], x["new_count"], x["known_total"]) for x in t] == [(str(two.id), 1, 3), (str(one.id), 2, 2)]
        assert t[0]["status_changed"][0]["status_after"] == 401
        history = insights.endpoint_history(s, a)
        assert [(h["status"], h["status_changed"]) for h in history] == [(200, False), (401, True)]
        with pytest.raises(ValidationFailed):
            insights.compare_scans(s, p, one, one)


SPEC = {
    "openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": f"https://{HOST}"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/users/{userId}": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "ok"}}}},
        "/status": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/users": {"post": {"responses": {"201": {"description": "ok"}}}},
    },
}  # fmt: skip


def test_spec_drift(db, project):
    with db.session_scope() as s:
        p = svc.get_project(s, project)
        art = s.get(
            m.ScanArtifact,
            __import__("uuid").UUID(svc.store_import(s, p, "openapi", json.dumps(SPEC).encode(), "spec.json")["artifact_id"]),
        )
        endpoint(s, project, "GET", "/users/{id}", sources=["openapi", "crawler"], auth_requirements=["bearerAuth"], validation_state="live",
                 response_fingerprints={"status": 200, "identity": None}, params=[("expand", "query", ["crawler"]), ("userId", "path", ["openapi"])])  # fmt: skip
        endpoint(s, project, "GET", "/status", auth_requirements=["observed:required"])
        endpoint(s, project, "GET", "/debug")
        endpoint(s, project, "POST", "/users", sources=["openapi"])  # only the document knows it
        endpoint(s, project, "GET", "/other", host="elsewhere.test")  # a host the document does not cover is not drift
        d = insights.spec_drift(s, p, art)
        assert d["counts"] == {
            "spec_operations": 3,
            "matched": 2,
            "undocumented": 1,
            "unobserved": 1,
            "auth_mismatch": 2,
            "extra_parameters": 1,
        }
        assert d["undocumented"][0]["path_template"] == "/debug" and d["unobserved"][0]["method"] == "POST"
        assert d["extra_parameters"][0]["parameters"] == ["expand (query)"]
        other = svc.create_project(s, "Other", "other")
        with pytest.raises(NotFound):
            insights.spec_drift(s, other, art)


def test_owasp_map_is_reference_material_not_a_result(db, project):
    with db.session_scope() as s:
        endpoint(s, project, "GET", "/v1/orders/{id}", params=[("callback_url", "query", []), ("limit", "query", [])])
        endpoint(s, project, "GET", "/v2/orders")
        s.add(m.VulnerabilityKnowledge(dedup_key="K1", title="x", owasp=["API1:2023"], cve_ids=[], ghsa_ids=[], cwe_ids=[], technologies=[], affected_versions=[]))  # fmt: skip
        s.flush()
        d = insights.owasp_matrix(s, svc.get_project(s, project))
        by = {c["category"]: c for c in d["categories"]}
        assert len(by) == 10 and not any(c["tested"] for c in by.values()) and d["security_testing"]["implemented"] is False
        assert by["API1:2023"]["endpoints"] == 1 and by["API1:2023"]["research_entries"] == 1
        assert by["API7:2023"]["endpoints"] == 1 and by["API4:2023"]["endpoints"] == 1 and by["API9:2023"]["endpoints"] == 2
        assert by["API10:2023"]["endpoints"] is None and by["API10:2023"]["why_unknown"]  # unknown is not zero
        assert "not a sign of a weakness" in d["note"]


LIVE = {"validation_state": "live", "response_fingerprints": {"status": 200, "identity": None}}


def stored_spec(s, project, spec):
    p = svc.get_project(s, project)
    return p, s.get(m.ScanArtifact, uuid.UUID(svc.store_import(s, p, "openapi", json.dumps(spec).encode(), "spec.json")["artifact_id"]))


def test_documented_as_public_or_optional_is_not_declared_authentication(db, project):
    """The importer writes "none" and "optional"; read as schemes they would turn every public endpoint into a contradiction."""
    with db.session_scope() as s:
        cases = {
            "/public": (["none"], LIVE, "open"),
            "/optional": (["optional", "bearerAuth:http:bearer"], LIVE, "open"),
            "/optional-refused": (["optional", "bearerAuth:http:bearer", "observed:required"], {}, "observed_required"),
            "/optional-only": (["optional"], LIVE, "open"),
            "/unvisited": (["none"], {}, "unknown"),
            "/refused": (["none", "observed:required"], {}, "observed_required"),
            "/both": (["none", "session:apiKey:cookie"], {}, "declared"),
        }
        for path, (auth, extra, expected) in cases.items():
            assert insights.auth_class(endpoint(s, project, "GET", path, auth_requirements=auth, **extra)) == expected, path
        assert insights.auth_summary(s, svc.get_project(s, project))["schemes"] == {"bearerAuth:http:bearer": 2, "session:apiKey:cookie": 1}


def test_drift_between_documented_and_real_authentication(db, project):
    bearer, ok = [{"bearerAuth": []}], {"responses": {"200": {"description": "ok"}}}
    spec = {**SPEC, "security": bearer, "paths": {
        "/public-refused": {"get": {"security": [], **ok}}, "/optional-refused": {"get": {"security": [{}, *bearer], **ok}},
        "/optional-open": {"get": {"security": [{}, *bearer], **ok}}, "/required-open": {"get": ok}, "/public-open": {"get": {"security": [], **ok}}, "/required-refused": {"get": ok},
    }}  # fmt: skip
    refused = {"auth_requirements": ["none", "observed:required"]}
    optional = ["optional", "bearerAuth:http:bearer"]
    with db.session_scope() as s:
        p, art = stored_spec(s, project, spec)
        for path, kw in (("/public-refused", refused), ("/optional-refused", {"auth_requirements": [*optional, "observed:required"]}),
                         ("/optional-open", {"auth_requirements": optional, **LIVE}), ("/required-open", {"auth_requirements": ["bearerAuth"], **LIVE}),
                         ("/public-open", {"auth_requirements": ["none"], **LIVE}), ("/required-refused", {"auth_requirements": ["observed:required"]})):  # fmt: skip
            endpoint(s, project, "GET", path, **kw)
        found = {r["path_template"]: r["detail"] for r in insights.spec_drift(s, p, art)["auth_mismatch"]}
    assert set(found) == {"/public-refused", "/optional-refused", "/required-open"}
    assert "does not require" in found["/public-refused"] and "got a 2xx" in found["/required-open"]


def test_drift_keeps_ports_apart(db, project):
    spec = {**SPEC, "servers": [{"url": f"https://{HOST}:8443"}], "paths": {"/status": SPEC["paths"]["/status"]}}
    with db.session_scope() as s:
        p, art = stored_spec(s, project, spec)
        endpoint(s, project, "GET", "/status")  # port 443: another service on the same host
        endpoint(s, project, "GET", "/debug")
        d = insights.spec_drift(s, p, art)
        assert (d["counts"]["matched"], d["counts"]["undocumented"], d["counts"]["unobserved"]) == (0, 0, 1) and d["hosts"] == [
            f"{HOST}:8443"
        ]
        for e in s.query(m.Endpoint):
            e.port = 8443
        s.flush()
        d = insights.spec_drift(s, p, art)
        assert (d["counts"]["matched"], d["counts"]["undocumented"], d["counts"]["unobserved"]) == (1, 1, 0)


@pytest.mark.parametrize("server", ["https://api.lab.test:99999", "https://api.lab.test:abc", "https://[::1"])
def test_drift_survives_a_document_with_an_impossible_server_address(db, project, server):
    with db.session_scope() as s:
        p, art = stored_spec(s, project, {**SPEC, "servers": [{"url": server}]})
        d = insights.spec_drift(s, p, art)
        assert d["counts"]["spec_operations"] == 0 and d["hosts"] == [] and "not valid" in d["warnings"][-1]


# ---- validation answers over time ------------------------------------------------------------
class Target:
    """Answers the validator: path -> status without credentials, and the one every identity gets."""

    def __init__(self, open_to_identity=False, **statuses):
        self.statuses, self.open_to_identity = statuses, open_to_identity

    @staticmethod
    def reply(url, status, body=b""):
        return BrokerResponse("GET", url, status, {"content-type": "application/json"}, [], body, False, 1.0, "192.0.2.1", {}, b"")

    async def get(self, url, **kw):
        return self.reply(url, 404)

    async def request(self, method, url, auth=None, **kw):
        status = 200 if auth and self.open_to_identity else self.statuses[url.rsplit("/", 1)[1]]
        return self.reply(url, status, b"{}")


def validated_scan(s, project, day, target, auth=None):
    sc = scan(s, project, [])
    sc.created_at = datetime(2026, 1, day, tzinfo=UTC)
    asyncio.run(EndpointValidator(s, target, project, sc.id, auth).validate_all(revalidate=True))
    s.flush()
    return sc


def test_every_validator_answer_shows_up_in_comparison_and_timeline(db, project):
    with db.session_scope() as s:
        opened, gone = endpoint(s, project, "GET", "/opened"), endpoint(s, project, "GET", "/gone")
        p = svc.get_project(s, project)
        one = validated_scan(s, project, 1, Target(opened=401, gone=200))
        assert insights.auth_class(opened) == "observed_required" and gone.validation_state == "live"
        two = validated_scan(s, project, 2, Target(opened=200, gone=404))
        assert "observed:required" not in opened.auth_requirements and insights.auth_class(opened) == "open"
        assert gone.validation_state == "not_found" and gone.classification != "validated"
        expected = [("/gone", 200, 404), ("/opened", 401, 200)]

        def changes(rows):
            return [(r["path_template"], r["status_before"], r["status_after"]) for r in rows]

        assert changes(insights.compare_scans(s, p, one, two)["status_changed"]) == expected
        newest = insights.timeline(s, p)[0]
        assert changes(newest["status_changed"]) == expected and newest["status_changed_count"] == 2 and newest["new_count"] == 0
        assert [h["status"] for h in insights.endpoint_history(s, gone)] == [200, 404]
        validated_scan(s, project, 3, Target(opened=403, gone=404))
        assert insights.auth_class(opened) == "observed_required"


def test_using_an_identity_does_not_look_like_the_endpoint_opened(db, project):
    with db.session_scope() as s:
        e = endpoint(s, project, "GET", "/me")
        p = svc.get_project(s, project)
        one = validated_scan(s, project, 1, Target(me=401))
        user = {"user_a": AuthMaterial("user_a", {"Authorization": "Bearer x"}, {})}
        two = validated_scan(s, project, 2, Target(me=401, open_to_identity=True), user)
        assert e.response_fingerprints["identity"] == "user_a" and e.response_fingerprints["status"] == 200
        assert insights.auth_class(e) == "observed_required"
        assert insights.compare_scans(s, p, one, two)["status_changed"] == [] and insights.timeline(s, p)[0]["status_changed"] == []


def test_comparison_runs_from_older_to_newer_whatever_the_order(db, project):
    with db.session_scope() as s:
        a, b = endpoint(s, project, "GET", "/a"), endpoint(s, project, "GET", "/b")
        old = scan(s, project, [(a, "crawler", None)])
        new = scan(s, project, [(b, "crawler", None)])
        old.created_at, new.created_at = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC)
        s.flush()
        p = svc.get_project(s, project)
        for pair in ((old, new), (new, old)):
            d = insights.compare_scans(s, p, *pair)
            assert d["base"]["id"] == str(old.id) and [x["path_template"] for x in d["added"]] == ["/b"]
            assert [x["path_template"] for x in d["missing"]] == ["/a"]


# ---- large inventories -------------------------------------------------------------------------
def test_a_limited_timeline_reads_only_its_scans_and_counts_the_same(db, project, monkeypatch):
    with db.session_scope() as s:
        p = svc.get_project(s, project)
        eps = [endpoint(s, project, "GET", f"/p{i:02}") for i in range(40)]
        start = datetime(2026, 1, 1, tzinfo=UTC)
        for n in range(8):
            mine = eps[: n * 5 + 5] if n % 3 else eps[n : n + 3]
            sc = scan(
                s, project, [(e, "crawler", None) for e in mine] + [(e, "apisec-validator", 200 + (i * n) % 3) for i, e in enumerate(mine)]
            )
            sc.created_at = start + timedelta(days=n)
        s.flush()
        full = insights.timeline(s, p, 100)
        assert [x["known_total"] for x in full] == [40, 30, 30, 25, 15, 15, 10, 3] and [x["new_count"] for x in full] == [
            10,
            0,
            5,
            10,
            0,
            5,
            7,
            3,
        ]
        assert any(x["status_changed_count"] for x in full[:3])
        read = []
        real = insights._observed
        monkeypatch.setattr(insights, "_observed", lambda s, scan_id: read.append(scan_id) or real(s, scan_id))
        for limit in (1, 3, 7):
            read.clear()
            assert insights.timeline(s, p, limit) == full[:limit] and len(read) == limit


def test_analysis_does_not_load_parameters_or_disturb_the_session(db, project):
    from sqlalchemy import event

    with db.session_scope() as s:
        for i in range(30):
            endpoint(s, project, "GET", f"/r{i}/{{id}}", params=[("id", "path", []), ("limit", "query", [])])
    with db.session_scope() as s:
        p = svc.get_project(s, project)
        statements = []
        event.listen(db.get_engine(), "before_cursor_execute", lambda c, cur, sql, *a: statements.append(sql))
        p.description = "changed in this transaction"
        rows = insights.all_endpoints(s, p)
        assert len(rows) == 30 and len(statements) <= 2
        insights.structure(s, p), insights.owasp_matrix(s, p), insights.related(s, p, rows[0]), insights.auth_summary(s, p)
        assert len(statements) < 12  # not one per endpoint
        assert svc.list_endpoints(s, p, limit=1)[1][0].parameters  # complete rows elsewhere
    with db.session_scope() as s:
        assert svc.get_project(s, project).description == "changed in this transaction"


def test_inventory_filters_by_source_exactly_on_both_databases(db, project):
    from sqlalchemy.dialects import postgresql

    with db.session_scope() as s:
        for path, sources in (
            ("/a", ["har"]),
            ("/b", ["har2", "crawler"]),
            ("/c", ["HAR"]),
            ("/d", ["har_%"]),
            ("/e", ["caf\u00e9", "har"]),
        ):
            endpoint(s, project, "GET", path, sources=sources)
        p = svc.get_project(s, project)

        def paths(source, **kw):
            return [e.path_template for e in svc.list_endpoints(s, p, source=source, **kw)[1]]

        assert (
            paths("har") == ["/a", "/e"]
            and paths("HAR") == ["/c"]
            and paths("caf\u00e9") == ["/e"]
            and paths("har_%") == ["/d"]
            and paths("ha") == []
        )
        assert svc.list_endpoints(s, p, source="har", limit=1, offset=1)[0] == 2 and paths("har", limit=1, offset=1) == ["/e"]

        # PostgreSQL stores jsonb, whose text form does not escape: there the question has to be asked of the value
        class Pg:
            dialect = postgresql.dialect()

        class Spy:
            def get_bind(self):
                return Pg

            def scalars(self, q):
                self.sql = str(q.compile(dialect=Pg.dialect))
                return []

        spy = Spy()
        svc.list_endpoints(spy, p, source="caf\u00e9")
        assert "CAST(endpoints.sources AS JSONB) @> " in spy.sql
