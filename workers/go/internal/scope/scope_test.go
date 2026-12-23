package scope

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"apisec/workers/internal/contracts"
)

type scopeVectors struct {
	Policy contracts.Scope `json:"policy"`
	URLs   []struct {
		URL     string `json:"url"`
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	} `json:"urls"`
	IPs []struct {
		IP      string `json:"ip"`
		Allowed bool   `json:"allowed"`
	} `json:"ips"`
}

func load(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("../../../contracts/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func TestSharedScopeVectors(t *testing.T) {
	var v scopeVectors
	load(t, "scope-vectors.json", &v)
	p, err := New(v.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.URLs) < 30 || len(v.IPs) < 20 {
		t.Fatal("vector file unexpectedly small")
	}
	for _, c := range v.URLs {
		d := p.EvaluateURL(c.URL)
		if d.Allowed != c.Allowed || d.Reason != c.Reason {
			t.Errorf("%q: got (%v,%s %s) want (%v,%s)", c.URL, d.Allowed, d.Reason, d.Detail, c.Allowed, c.Reason)
		}
	}
	for _, c := range v.IPs {
		if d := p.EvaluateIP(netip.MustParseAddr(c.IP)); d.Allowed != c.Allowed {
			t.Errorf("ip %s: got %v (%s) want %v", c.IP, d.Allowed, d.Reason, c.Allowed)
		}
	}
}

func TestSharedURLVectors(t *testing.T) {
	var v struct {
		Vectors []struct {
			Input     string `json:"input"`
			OK        bool   `json:"ok"`
			Canonical string `json:"canonical"`
		} `json:"vectors"`
	}
	load(t, "url-vectors.json", &v)
	for _, c := range v.Vectors {
		u, err := NormalizeURL(c.Input)
		if (err == nil) != c.OK {
			t.Errorf("%q: ok=%v want %v (err=%v)", c.Input, err == nil, c.OK, err)
			continue
		}
		if c.OK && u.CanonicalWithQuery() != c.Canonical {
			t.Errorf("%q: got %q want %q", c.Input, u.CanonicalWithQuery(), c.Canonical)
		}
	}
}

func TestPolicyFailsClosed(t *testing.T) {
	if _, err := New(contracts.Scope{Rules: []contracts.Rule{{Action: "include", Kind: "regex", Pattern: ".*"}}}); err == nil {
		t.Fatal("unknown rule kind must be rejected")
	}
	if _, err := New(contracts.Scope{AllowPrivateCIDRs: []string{"nonsense"}}); err == nil {
		t.Fatal("bad lab CIDR must be rejected")
	}
	p, _ := New(contracts.Scope{})
	if p.EvaluateURL("https://example.com/").Allowed {
		t.Fatal("empty policy must deny")
	}
}

func TestAzureWireServerAlwaysBlocked(t *testing.T) {
	// 168.63.129.16 is a public address, so only the always-blocked list can refuse it,
	// even when an operator includes its /24 explicitly.
	p, err := New(contracts.Scope{Rules: []contracts.Rule{{ID: "r1", Action: "include", Kind: "cidr", Pattern: "168.63.129.0/24", AnyPort: true}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://168.63.129.16/", "http://168.63.129.16:32526/vmSettings"} {
		if d := p.EvaluateURL(u); d.Allowed || d.Reason != "blocked_address" {
			t.Errorf("%s: got (%v,%s) want blocked_address", u, d.Allowed, d.Reason)
		}
	}
	for _, ip := range []string{"168.63.129.16", "::ffff:168.63.129.16"} {
		if d := p.EvaluateIP(netip.MustParseAddr(ip)); d.Allowed {
			t.Errorf("ip %s: must be blocked", ip)
		}
	}
	if d := p.EvaluateURL("http://168.63.129.17/"); !d.Allowed {
		t.Errorf("neighbouring address must stay allowed, got %s", d.Reason)
	}
}
