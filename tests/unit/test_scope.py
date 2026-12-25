import json
from pathlib import Path

import pytest

from apisec.domain.errors import ValidationFailed
from apisec.domain.scope import ScopePolicy, make_rule

VECTORS = json.loads((Path(__file__).parents[2] / "workers/contracts/scope-vectors.json").read_text())
POLICY = ScopePolicy.from_dict(VECTORS["policy"])


@pytest.mark.parametrize("v", VECTORS["urls"], ids=lambda v: v["url"])
def test_url_vectors(v):
    d = POLICY.evaluate_url(v["url"])
    assert (d.allowed, d.reason) == (v["allowed"], v["reason"]), d


@pytest.mark.parametrize("v", VECTORS["ips"], ids=lambda v: v["ip"])
def test_ip_vectors(v):
    assert POLICY.evaluate_ip(v["ip"]).allowed is v["allowed"]


def test_empty_policy_denies_everything():
    assert ScopePolicy().evaluate_url("https://example.com/").reason == "no_include_rules"


def test_exclusion_overrides_inclusion_regardless_of_order():
    for order in ([0, 1], [1, 0]):
        rules = [make_rule("include", "wildcard", "*.example.com"), make_rule("exclude", "domain", "x.example.com")]
        p = ScopePolicy(rules=tuple(rules[i] for i in order))
        assert not p.evaluate_url("https://x.example.com/").allowed
        assert p.evaluate_url("https://y.example.com/").allowed


def test_private_ip_include_still_blocked_without_lab_allowance():
    p = ScopePolicy(rules=(make_rule("include", "cidr", "10.0.0.0/24", any_port=True),))
    d = p.evaluate_url("http://10.0.0.5:8080/")
    assert not d.allowed and d.reason == "blocked_address"
    lab = ScopePolicy(rules=p.rules, allow_private_cidrs=("10.0.0.0/24",))
    assert lab.evaluate_url("http://10.0.0.5:8080/").allowed
    assert lab.evaluate_ip("10.0.0.5").allowed and not lab.evaluate_ip("10.0.1.5").allowed


def test_metadata_blocked_even_when_range_is_allow_listed():
    p = ScopePolicy(
        rules=(make_rule("include", "cidr", "169.254.0.0/16", any_port=True),),
        allow_private_cidrs=("169.254.0.0/16",),
    )
    assert not p.evaluate_url("http://169.254.169.254/").allowed
    assert not p.evaluate_ip("169.254.169.254").allowed


def test_azure_wireserver_blocked_even_when_explicitly_included():
    # 168.63.129.16 is a public address, so only the always-blocked list can refuse it.
    p = ScopePolicy(rules=(make_rule("include", "cidr", "168.63.129.0/24", any_port=True),))
    for url in ("http://168.63.129.16/", "http://168.63.129.16:32526/vmSettings"):
        d = p.evaluate_url(url)
        assert not d.allowed and d.reason == "blocked_address", (url, d)
    assert not p.evaluate_ip("168.63.129.16").allowed
    assert p.evaluate_url("http://168.63.129.17/").allowed


def test_evaluate_host_for_tunnels():
    assert POLICY.evaluate_host("api.example.com", 443).allowed
    assert POLICY.evaluate_host("partner.example.org", 443).allowed
    assert not POLICY.evaluate_host("partner.example.org", 80).allowed
    assert not POLICY.evaluate_host("evil.net", 443).allowed
    assert not POLICY.evaluate_host("admin.shop.example.com", 443).allowed


@pytest.mark.parametrize(
    "kind,pattern",
    [
        ("wildcard", "*"),
        ("wildcard", "*.com"),
        ("wildcard", "example.com"),
        ("domain", "exa mple.com"),
        ("domain", "a/b"),
        ("cidr", "999.1.1.1/8"),
        ("url_prefix", "ftp://x/"),
        ("regex", ".*"),
    ],
)
def test_invalid_rules_rejected(kind, pattern):
    with pytest.raises(ValidationFailed):
        make_rule("include", kind, pattern)


def test_domain_rule_with_ip_becomes_cidr():
    r = make_rule("include", "domain", "127.0.0.1", any_port=True)
    assert r.kind.value == "cidr" and r.pattern == "127.0.0.1/32"


def test_url_prefix_exclusion_cannot_be_disabled_by_a_port_list():
    # The URL already names the port; a contradicting list used to make the exclusion match nothing.
    include = make_rule("include", "domain", "api.example.com", [8443])
    for ports in ([], [443], [8443]):
        policy = ScopePolicy(rules=(include, make_rule("exclude", "url_prefix", "https://api.example.com:8443/admin", ports)))
        assert policy.evaluate_url("https://api.example.com:8443/admin/x").reason == "excluded"
        assert policy.evaluate_url("https://api.example.com:8443/public").allowed
        saved = policy.to_dict()  # what a stored rule and the Go worker see
        saved["rules"][1]["ports"] = ports
        assert ScopePolicy.from_dict(saved).to_dict()["rules"][1]["ports"] == []
