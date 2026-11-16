"""Infrastructure-context tools (port scanners). Not part of API testing.

They run only when (1) the project carries a separate network-scan authorisation, (2) the adapter
is explicitly enabled, and (3) the orchestrator has resolved in-scope hosts and filtered every
address through the scope policy. Tools receive literal IP addresses, never hostnames.
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET  # noqa: S405 - parses output of a tool we launched
from collections.abc import Iterable

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.tools._util import loads, rate

_INFRA = Capabilities(stage="infrastructure", category="infrastructure", network="target", scope_enforcement="preflight",
                      produces=("service",), requires_explicit_enable=True, requires_network_authorization=True)  # fmt: skip
DEFAULT_PORTS = "80,443,8000,8080,8443,3000,5000,9000"


def validated_ips(ctx: AdapterContext) -> list[str]:
    out = []
    for ip in ctx.options.get("resolved_ips") or []:
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            continue
        if ctx.policy.evaluate_ip(addr).allowed:
            out.append(str(addr))
    return list(dict.fromkeys(out))[:256]


def ports(ctx: AdapterContext) -> str:
    raw = str(ctx.options.get("ports", DEFAULT_PORTS))
    parts = [p for p in raw.split(",") if p.strip().replace("-", "").isdigit()]
    return ",".join(parts[:100]) or DEFAULT_PORTS


def service_event(source: str, ip: str, port: int, proto: str = "tcp", service: str = "") -> DiscoveryEvent:
    return DiscoveryEvent(source=source, kind="service", classification=Classification.OBSERVED, host=ip,
                          raw={"port": port, "protocol": proto, "service": service[:100]})  # fmt: skip


class NmapAdapter(ExternalToolAdapter):
    name = "nmap"
    title = "Nmap"
    homepage = "https://nmap.org"
    binary = "nmap"
    version_args = ("--version",)
    timeout = 900.0
    capabilities = _INFRA

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        ips = validated_ips(ctx)
        if ips:
            # TCP connect scan, no host discovery, no DNS, no scripts, no OS detection.
            yield [binary, "-sT", "-Pn", "-n", "--open", "-oX", "-", "-p", ports(ctx), "--max-rate", str(rate(ctx) * 10),
                   "--host-timeout", "120s", "--max-retries", "1", *ips], None  # fmt: skip

    def __init__(self) -> None:
        super().__init__()
        self._xml: list[str] = []

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        self._xml.append(line)
        if "</nmaprun>" not in line:
            return
        doc, self._xml = "\n".join(self._xml), []
        if "<!ENTITY" in doc:
            return
        root = ET.fromstring(doc)  # noqa: S314 - entity declarations rejected above
        for host in root.iter("host"):
            addr = host.find("address")
            ip = addr.get("addr", "") if addr is not None else ""
            for port in host.iter("port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    svc = port.find("service")
                    yield service_event(self.name, ip, int(port.get("portid", "0")), port.get("protocol", "tcp"),
                                        svc.get("name", "") if svc is not None else "")  # fmt: skip


class NaabuAdapter(ExternalToolAdapter):
    name = "naabu"
    title = "Naabu"
    homepage = "https://github.com/projectdiscovery/naabu"
    binary = "naabu"
    version_args = ("-version",)
    capabilities = _INFRA

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        ips = validated_ips(ctx)
        if ips:
            yield [binary, "-host", ",".join(ips), "-p", ports(ctx), "-json", "-silent", "-rate", str(rate(ctx) * 10),
                   "-scan-type", "c", "-Pn", "-disable-update-check"], None  # fmt: skip

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        port = d.get("port")
        port = port.get("Port") if isinstance(port, dict) else port
        if d.get("ip") and isinstance(port, int):
            yield service_event(self.name, str(d["ip"]), port)


class MasscanAdapter(ExternalToolAdapter):
    name = "masscan"
    title = "Masscan"
    homepage = "https://github.com/robertdavidgraham/masscan"
    binary = "masscan"
    version_args = ("--version",)
    capabilities = _INFRA

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        ips = [ip for ip in validated_ips(ctx) if ":" not in ip]
        if ips:
            yield [binary, "-p", ports(ctx), "--rate", str(min(rate(ctx) * 10, 1000)), "-oJ", "-", "--wait", "3", *ips], None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        line = line.strip().rstrip(",")
        if not line.startswith("{"):
            return
        d = loads(line)
        for p in d.get("ports") or []:
            if p.get("status", "open") == "open" and isinstance(p.get("port"), int):
                yield service_event(self.name, str(d.get("ip", "")), p["port"], str(p.get("proto", "tcp")))
