from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Protocol

from apisec.domain.scope import ScopeDecision, ScopePolicy


class Resolver(Protocol):
    async def resolve(self, host: str, port: int) -> list[str]: ...


class SystemResolver:
    async def resolve(self, host: str, port: int) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(str(info[4][0]) for info in infos))


class ScopeBlocked(Exception):
    """Raised at connection time; carries the decision so callers can record it."""

    def __init__(self, host: str, decision: ScopeDecision) -> None:
        super().__init__(f"connection to {host} refused: {decision.reason} {decision.detail}".strip())
        self.host = host
        self.decision = decision


async def resolve_and_check(resolver: Resolver, policy: ScopePolicy, host: str, port: int) -> list[str]:
    """Resolve `host` and return addresses that may be connected to.

    If *any* returned address is refused the whole answer is refused: a mixed public/private
    answer is the signature of DNS rebinding and of split-horizon mistakes alike.
    """
    try:
        addrs = await resolver.resolve(host, port)
    except OSError as exc:
        raise ScopeBlocked(host, ScopeDecision(False, "dns_failure", detail=str(exc))) from exc
    if not addrs:
        raise ScopeBlocked(host, ScopeDecision(False, "dns_failure", detail="no addresses"))
    for a in addrs:
        d = policy.evaluate_ip(a)
        if not d.allowed:
            raise ScopeBlocked(host, d)
    return addrs
