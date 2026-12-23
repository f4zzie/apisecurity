"""Special-purpose address space that is refused by default.

This list is mirrored by the Go worker (workers/go/internal/scope) and both implementations are
checked against workers/contracts/scope-vectors.json.
"""

from __future__ import annotations

import ipaddress

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

BLOCKED_NETWORKS: list[tuple[str, str]] = [
    ("0.0.0.0/8", "unspecified"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "cgnat"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link_local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "reserved"),
    ("192.0.2.0/24", "documentation"),
    ("192.88.99.0/24", "reserved"),
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmark"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    # Deprecated IPv4-compatible (RFC 4291 2.5.5.1) and SIIT (RFC 2765) forms embed an IPv4 address
    # that some stacks still translate or tunnel. Nothing legitimate is hosted there.
    ("::/96", "ipv4_compatible"),
    ("::ffff:0:0:0/96", "siit"),
    ("64:ff9b::/96", "nat64"),
    ("64:ff9b:1::/48", "nat64"),
    ("100::/64", "discard"),
    ("2001::/23", "reserved"),
    ("2001:db8::/32", "documentation"),
    ("2002::/16", "6to4"),
    ("fc00::/7", "private"),
    ("fe80::/10", "link_local"),
    ("fec0::/10", "reserved"),
    ("ff00::/8", "multicast"),
]

# Never reachable, even when an operator allow-lists the surrounding private range.
ALWAYS_BLOCKED: list[tuple[str, str]] = [
    ("169.254.169.254/32", "cloud_metadata"),
    ("169.254.170.2/32", "cloud_metadata"),
    ("100.100.100.200/32", "cloud_metadata"),
    ("fd00:ec2::254/128", "cloud_metadata"),
    # Azure WireServer: a public address that Azure VMs use for host agent, DHCP and health
    # traffic. It is never a legitimate scan target and the generic special-purpose list cannot
    # catch it, so it is blocked explicitly.
    ("168.63.129.16/32", "cloud_metadata"),
]

_BLOCKED = [(ipaddress.ip_network(n), c) for n, c in BLOCKED_NETWORKS]
_ALWAYS = [(ipaddress.ip_network(n), c) for n, c in ALWAYS_BLOCKED]


def unwrap(ip: IPAddress) -> IPAddress:
    """Collapse IPv4-mapped IPv6 to the IPv4 address it really connects to."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def always_blocked_category(ip: IPAddress) -> str | None:
    ip = unwrap(ip)
    for net, cat in _ALWAYS:
        if ip.version == net.version and ip in net:
            return cat
    return None


def blocked_category(ip: IPAddress) -> str | None:
    ip = unwrap(ip)
    for net, cat in _BLOCKED:
        if ip.version == net.version and ip in net:
            return cat
    return None
