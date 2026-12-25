"""Scope policy: the single definition of what APIsec is allowed to talk to.

Decisions are pure functions of (policy, url) and (policy, host, ip, port). The request broker,
the egress proxy and the Go worker all enforce the same policy; nothing else may open sockets
to targets.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from apisec.domain.enums import ScopeAction, ScopeKind
from apisec.domain.errors import ValidationFailed
from apisec.domain.networks import IPAddress, always_blocked_category, blocked_category, unwrap
from apisec.domain.urls import NormalizedUrl, UrlError, normalize_host, normalize_url

DEFAULT_PORTS = (80, 443)
ALLOWED_SCHEMES = ("http", "https")
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NUMERICISH = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)


@dataclass(frozen=True)
class ScopeRule:
    action: ScopeAction
    kind: ScopeKind
    pattern: str
    ports: tuple[int, ...] = ()
    any_port: bool = False
    id: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action.value,
            "kind": self.kind.value,
            "pattern": self.pattern,
            "ports": list(self.ports),
            "any_port": self.any_port,
        }


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    rule_id: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason, "rule_id": self.rule_id, "detail": self.detail}


def make_rule(
    action: str,
    kind: str,
    pattern: str,
    ports: list[int] | tuple[int, ...] = (),
    any_port: bool = False,
    id: str | None = None,
    note: str = "",
) -> ScopeRule:
    """Validate and canonicalise a rule. Raises ValidationFailed on anything ambiguous."""
    try:
        act, knd = ScopeAction(action), ScopeKind(kind)
    except ValueError as exc:
        raise ValidationFailed(f"invalid scope rule: {exc}") from exc
    pattern = pattern.strip()
    for p in ports:
        if not (isinstance(p, int) and 0 < p < 65536):
            raise ValidationFailed(f"invalid port {p!r}")
    if knd is ScopeKind.DOMAIN:
        try:
            pattern = normalize_host(pattern)
        except UrlError as exc:
            raise ValidationFailed(f"invalid domain {pattern!r}: {exc}") from exc
        if _is_ip(pattern):
            knd = ScopeKind.CIDR
            pattern = str(ipaddress.ip_network(pattern.strip("[]")))
        elif not _valid_hostname(pattern):
            raise ValidationFailed(f"invalid domain {pattern!r}")
    elif knd is ScopeKind.WILDCARD:
        if not pattern.startswith("*."):
            raise ValidationFailed("wildcard rules must look like *.example.com")
        try:
            base = normalize_host(pattern[2:])
        except UrlError as exc:
            raise ValidationFailed(f"invalid wildcard {pattern!r}: {exc}") from exc
        if not _valid_hostname(base) or "." not in base:
            raise ValidationFailed("wildcard rules need a registrable base, e.g. *.example.com")
        pattern = "*." + base
    elif knd is ScopeKind.CIDR:
        try:
            pattern = str(ipaddress.ip_network(pattern, strict=False))
        except ValueError as exc:
            raise ValidationFailed(f"invalid CIDR {pattern!r}") from exc
    elif knd is ScopeKind.URL_PREFIX:
        try:
            n = normalize_url(pattern)
        except UrlError as exc:
            raise ValidationFailed(f"invalid URL prefix {pattern!r}: {exc}") from exc
        pattern = n.origin + n.path
        # The URL names the port. A second list could contradict it, and an exclusion would then never match.
        ports, any_port = (), False
    return ScopeRule(act, knd, pattern, tuple(sorted(set(ports))), any_port, id, note)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _valid_hostname(host: str) -> bool:
    if len(host) > 253 or not host:
        return False
    return all(_HOST_LABEL.match(label) for label in host.split("."))


@dataclass(frozen=True)
class ScopePolicy:
    rules: tuple[ScopeRule, ...] = ()
    # Private/loopback ranges an operator explicitly permits (isolated labs). Empty by default.
    allow_private_cidrs: tuple[str, ...] = ()
    default_ports: tuple[int, ...] = DEFAULT_PORTS
    _lab_nets: tuple[Any, ...] = field(default=(), compare=False, repr=False)

    def __post_init__(self) -> None:
        nets = []
        for c in self.allow_private_cidrs:
            try:
                nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError as exc:
                raise ValidationFailed(f"invalid allow_private_cidrs entry {c!r}") from exc
        object.__setattr__(self, "_lab_nets", tuple(nets))

    # ---- construction / serialisation -------------------------------------------------
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScopePolicy:
        rules = tuple(
            make_rule(r["action"], r["kind"], r["pattern"], r.get("ports") or (), bool(r.get("any_port")), r.get("id"))
            for r in data.get("rules", [])
        )
        return cls(
            rules=rules,
            allow_private_cidrs=tuple(data.get("allow_private_cidrs", ())),
            default_ports=tuple(data.get("default_ports", DEFAULT_PORTS)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rules": [r.to_dict() for r in self.rules],
            "allow_private_cidrs": list(self.allow_private_cidrs),
            "default_ports": list(self.default_ports),
        }

    @property
    def includes(self) -> list[ScopeRule]:
        return [r for r in self.rules if r.action is ScopeAction.INCLUDE]

    @property
    def excludes(self) -> list[ScopeRule]:
        return [r for r in self.rules if r.action is ScopeAction.EXCLUDE]

    # ---- URL-level decision -----------------------------------------------------------
    def evaluate_url(self, url: str | NormalizedUrl) -> ScopeDecision:
        if isinstance(url, str):
            try:
                n = normalize_url(url)
            except UrlError as exc:
                return ScopeDecision(False, "invalid_url", detail=str(exc))
        else:
            n = url
        if n.scheme not in ALLOWED_SCHEMES:
            return ScopeDecision(False, "scheme_not_allowed", detail=n.scheme)
        if n.has_userinfo:
            return ScopeDecision(False, "userinfo_not_allowed")
        host_ip = _parse_ip(n.host)
        if host_ip is None and _NUMERICISH.match(n.host):
            # 2130706433, 0x7f.1, 017700000001 ... resolvers turn these into addresses.
            return ScopeDecision(False, "ambiguous_ip_literal", detail=n.host)
        for rule in self.excludes:
            if _rule_matches(rule, n, host_ip, self.default_ports, for_exclude=True):
                return ScopeDecision(False, "excluded", rule.id, rule.pattern)
        if not self.includes:
            return ScopeDecision(False, "no_include_rules")
        port_miss: ScopeRule | None = None
        for rule in self.includes:
            if _rule_matches(rule, n, host_ip, self.default_ports, check_port=False):
                if _port_ok(rule, n.port, self.default_ports):
                    if host_ip is not None:
                        ipd = self._ip_default_block(host_ip)
                        if ipd is not None:
                            return ipd
                    return ScopeDecision(True, "included", rule.id, rule.pattern)
                port_miss = rule
        if port_miss is not None:
            return ScopeDecision(False, "port_not_allowed", port_miss.id, str(n.port))
        return ScopeDecision(False, "not_in_scope", detail=n.host)

    def evaluate_host(self, host: str, port: int) -> ScopeDecision:
        """Host+port decision used for CONNECT tunnels where no path is visible.

        A host that is only in scope through URL-prefix rules is allowed at tunnel level; the
        path is enforced by whoever builds the request (the broker always calls evaluate_url).
        """
        scheme = "https" if port == 443 else "http"
        try:
            n = normalize_url(f"{scheme}://{_bracket(host)}:{port}/")
        except UrlError as exc:
            return ScopeDecision(False, "invalid_url", detail=str(exc))
        d = self.evaluate_url(n)
        if d.allowed or d.reason != "not_in_scope":
            return d
        for rule in self.includes:
            if rule.kind is ScopeKind.URL_PREFIX:
                p = normalize_url(rule.pattern)
                if p.host == n.host and p.port == port:
                    return ScopeDecision(True, "included_host_of_prefix", rule.id, rule.pattern)
        return d

    # ---- connection-level decision ----------------------------------------------------
    def evaluate_ip(self, ip: str | IPAddress) -> ScopeDecision:
        """Decide whether a *resolved* address may be connected to. Call for every connection."""
        try:
            addr = unwrap(ipaddress.ip_address(ip) if isinstance(ip, str) else ip)
        except ValueError:
            return ScopeDecision(False, "invalid_ip", detail=str(ip))
        for rule in self.excludes:
            if rule.kind is ScopeKind.CIDR:
                net = ipaddress.ip_network(rule.pattern)
                if addr.version == net.version and addr in net:
                    return ScopeDecision(False, "excluded", rule.id, rule.pattern)
        blocked = self._ip_default_block(addr)
        return blocked or ScopeDecision(True, "ip_allowed", detail=str(addr))

    def _ip_default_block(self, addr: IPAddress) -> ScopeDecision | None:
        addr = unwrap(addr)
        cat = always_blocked_category(addr)
        if cat:
            return ScopeDecision(False, "blocked_address", detail=f"{cat}:{addr}")
        cat = blocked_category(addr)
        if cat and not any(addr.version == n.version and addr in n for n in self._lab_nets):
            return ScopeDecision(False, "blocked_address", detail=f"{cat}:{addr}")
        return None


def _bracket(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _parse_ip(host: str) -> IPAddress | None:
    try:
        return unwrap(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


def _port_ok(rule: ScopeRule, port: int, defaults: tuple[int, ...]) -> bool:
    if rule.kind is ScopeKind.URL_PREFIX:
        return True  # the port is part of the prefix itself
    if rule.any_port:
        return True
    return port in (rule.ports or defaults)


def _rule_matches(
    rule: ScopeRule,
    n: NormalizedUrl,
    host_ip: IPAddress | None,
    defaults: tuple[int, ...],
    *,
    for_exclude: bool = False,
    check_port: bool = True,
) -> bool:
    if rule.kind is ScopeKind.DOMAIN:
        hit = host_ip is None and n.host == rule.pattern
    elif rule.kind is ScopeKind.WILDCARD:
        hit = host_ip is None and n.host.endswith(rule.pattern[1:]) and n.host != rule.pattern[2:]
    elif rule.kind is ScopeKind.CIDR:
        net = ipaddress.ip_network(rule.pattern)
        hit = host_ip is not None and host_ip.version == net.version and host_ip in net
    else:
        p = normalize_url(rule.pattern)
        hit = p.scheme == n.scheme and p.host == n.host and p.port == n.port and _path_has_prefix(n.path, p.path)
    if not hit:
        return False
    if for_exclude:
        # An exclusion with explicit ports only removes those ports; otherwise the whole host.
        return not rule.ports or n.port in rule.ports
    return _port_ok(rule, n.port, defaults) if check_port else True


def _path_has_prefix(path: str, prefix: str) -> bool:
    if prefix in ("", "/"):
        return True
    if prefix.endswith("/"):
        return path.startswith(prefix) or path == prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")
