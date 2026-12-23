package scope

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"apisec/workers/internal/contracts"
)

type Decision struct {
	Allowed bool
	Reason  string
	RuleID  string
	Detail  string
}

type blockedNet struct {
	prefix   netip.Prefix
	category string
}

func mustNets(items [][2]string) []blockedNet {
	out := make([]blockedNet, 0, len(items))
	for _, it := range items {
		out = append(out, blockedNet{netip.MustParsePrefix(it[0]), it[1]})
	}
	return out
}

// Mirrors apisec.domain.networks.BLOCKED_NETWORKS.
var blockedNetworks = mustNets([][2]string{
	{"0.0.0.0/8", "unspecified"}, {"10.0.0.0/8", "private"}, {"100.64.0.0/10", "cgnat"},
	{"127.0.0.0/8", "loopback"}, {"169.254.0.0/16", "link_local"}, {"172.16.0.0/12", "private"},
	{"192.0.0.0/24", "reserved"}, {"192.0.2.0/24", "documentation"}, {"192.88.99.0/24", "reserved"},
	{"192.168.0.0/16", "private"}, {"198.18.0.0/15", "benchmark"}, {"198.51.100.0/24", "documentation"},
	{"203.0.113.0/24", "documentation"}, {"224.0.0.0/4", "multicast"}, {"240.0.0.0/4", "reserved"},
	{"::/128", "unspecified"}, {"::1/128", "loopback"}, {"::/96", "ipv4_compatible"},
	{"::ffff:0:0:0/96", "siit"}, {"64:ff9b::/96", "nat64"},
	{"64:ff9b:1::/48", "nat64"}, {"100::/64", "discard"}, {"2001::/23", "reserved"},
	{"2001:db8::/32", "documentation"}, {"2002::/16", "6to4"}, {"fc00::/7", "private"},
	{"fe80::/10", "link_local"}, {"fec0::/10", "reserved"}, {"ff00::/8", "multicast"},
})

var alwaysBlocked = mustNets([][2]string{
	{"169.254.169.254/32", "cloud_metadata"}, {"169.254.170.2/32", "cloud_metadata"},
	{"100.100.100.200/32", "cloud_metadata"}, {"fd00:ec2::254/128", "cloud_metadata"},
	// Azure WireServer: public, but never a legitimate target (mirrors domain/networks.py).
	{"168.63.129.16/32", "cloud_metadata"},
})

var numericish = regexp.MustCompile(`(?i)^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$`)

type rule struct {
	contracts.Rule
	prefix netip.Prefix // cidr rules
	url    URL          // url_prefix rules
}

type Policy struct {
	rules        []rule
	lab          []netip.Prefix
	defaultPorts []int
}

// New compiles a policy. Any rule that cannot be understood is an error: fail closed.
func New(s contracts.Scope) (*Policy, error) {
	p := &Policy{defaultPorts: s.DefaultPorts}
	if len(p.defaultPorts) == 0 {
		p.defaultPorts = []int{80, 443}
	}
	for _, c := range s.AllowPrivateCIDRs {
		pf, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid allow_private_cidrs entry %q", c)
		}
		p.lab = append(p.lab, pf.Masked())
	}
	for _, r := range s.Rules {
		cr := rule{Rule: r}
		if r.Action != "include" && r.Action != "exclude" {
			return nil, fmt.Errorf("invalid rule action %q", r.Action)
		}
		switch r.Kind {
		case "domain", "wildcard":
		case "cidr":
			pf, err := netip.ParsePrefix(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid cidr rule %q", r.Pattern)
			}
			cr.prefix = pf.Masked()
		case "url_prefix":
			u, err := NormalizeURL(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid url_prefix rule %q", r.Pattern)
			}
			cr.url = u
		default:
			return nil, fmt.Errorf("invalid rule kind %q", r.Kind)
		}
		p.rules = append(p.rules, cr)
	}
	return p, nil
}

func parseIP(host string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func containsPort(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func (p *Policy) portOK(r rule, port int) bool {
	if r.Kind == "url_prefix" || r.AnyPort {
		return true
	}
	if len(r.Ports) > 0 {
		return containsPort(r.Ports, port)
	}
	return containsPort(p.defaultPorts, port)
}

func pathHasPrefix(path, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix) || path == strings.TrimRight(prefix, "/")
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func (p *Policy) hit(r rule, u URL, ip netip.Addr, isIP bool) bool {
	switch r.Kind {
	case "domain":
		return !isIP && u.Host == r.Pattern
	case "wildcard":
		return !isIP && strings.HasSuffix(u.Host, r.Pattern[1:]) && u.Host != r.Pattern[2:]
	case "cidr":
		return isIP && r.prefix.Contains(ip)
	default:
		return r.url.Scheme == u.Scheme && r.url.Host == u.Host && r.url.Port == u.Port && pathHasPrefix(u.Path, r.url.Path)
	}
}

func (p *Policy) EvaluateURL(raw string) Decision {
	u, err := NormalizeURL(raw)
	if err != nil {
		return Decision{false, "invalid_url", "", err.Error()}
	}
	return p.Evaluate(u)
}

func (p *Policy) Evaluate(u URL) Decision {
	if u.Scheme != "http" && u.Scheme != "https" {
		return Decision{false, "scheme_not_allowed", "", u.Scheme}
	}
	if u.HasUserinfo {
		return Decision{false, "userinfo_not_allowed", "", ""}
	}
	ip, isIP := parseIP(u.Host)
	if !isIP && numericish.MatchString(u.Host) {
		return Decision{false, "ambiguous_ip_literal", "", u.Host}
	}
	includes := 0
	for _, r := range p.rules {
		if r.Action == "include" {
			includes++
			continue
		}
		if p.hit(r, u, ip, isIP) && (len(r.Ports) == 0 || containsPort(r.Ports, u.Port)) {
			return Decision{false, "excluded", r.ID, r.Pattern}
		}
	}
	if includes == 0 {
		return Decision{false, "no_include_rules", "", ""}
	}
	var portMiss *rule
	for i := range p.rules {
		r := p.rules[i]
		if r.Action != "include" || !p.hit(r, u, ip, isIP) {
			continue
		}
		if p.portOK(r, u.Port) {
			if isIP {
				if d, blocked := p.defaultBlock(ip); blocked {
					return d
				}
			}
			return Decision{true, "included", r.ID, r.Pattern}
		}
		portMiss = &p.rules[i]
	}
	if portMiss != nil {
		return Decision{false, "port_not_allowed", portMiss.ID, fmt.Sprint(u.Port)}
	}
	return Decision{false, "not_in_scope", "", u.Host}
}

func (p *Policy) defaultBlock(ip netip.Addr) (Decision, bool) {
	ip = ip.Unmap()
	for _, b := range alwaysBlocked {
		if b.prefix.Contains(ip) {
			return Decision{false, "blocked_address", "", b.category + ":" + ip.String()}, true
		}
	}
	for _, b := range blockedNetworks {
		if b.prefix.Contains(ip) {
			for _, lab := range p.lab {
				if lab.Contains(ip) {
					return Decision{}, false
				}
			}
			return Decision{false, "blocked_address", "", b.category + ":" + ip.String()}, true
		}
	}
	return Decision{}, false
}

// EvaluateIP decides whether a resolved address may be connected to. Called from the dialer's
// Control hook, i.e. on the exact address about to be dialled.
func (p *Policy) EvaluateIP(ip netip.Addr) Decision {
	ip = ip.Unmap()
	for _, r := range p.rules {
		if r.Action == "exclude" && r.Kind == "cidr" && r.prefix.Contains(ip) {
			return Decision{false, "excluded", r.ID, r.Pattern}
		}
	}
	if d, blocked := p.defaultBlock(ip); blocked {
		return d
	}
	return Decision{true, "ip_allowed", "", ip.String()}
}
