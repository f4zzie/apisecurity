"""Passive sources: they query public datasets about the target and never contact it."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import parse_qsl, urlsplit

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.process import safe_arg
from apisec.recon.tools._util import loads, looks_like_url, parse_ts, query_param, url_event

_PASSIVE = Capabilities(
    stage="passive_discovery", network="third_party", produces=("url",), consumes="domains",
    default_classification=Classification.HISTORICAL,
)  # fmt: skip


def _domains(ctx: AdapterContext) -> list[str]:
    return [safe_arg(d) for d in ctx.domains[:25]]


class GauAdapter(ExternalToolAdapter):
    name = "gau"
    title = "gau (GetAllUrls)"
    homepage = "https://github.com/lc/gau"
    binary = "gau"
    version_args = ("--version",)
    pinned_version = "2.2.4"
    install = {"go": "github.com/lc/gau/v2/cmd/gau"}
    capabilities = _PASSIVE

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        doms = _domains(ctx)
        if doms:
            argv = [binary, "--json", "--threads", "2", "--timeout", "30",
                    "--providers", str(ctx.options.get("providers", "wayback,commoncrawl,otx"))]  # fmt: skip
            if ctx.options.get("include_subdomains"):
                argv.append("--subs")
            yield argv, ("\n".join(doms) + "\n").encode()

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        url = loads(line).get("url") if line.startswith("{") else line.strip()
        if isinstance(url, str) and looks_like_url(url):
            yield url_event(self.name, url, Classification.HISTORICAL)


class WaybackurlsAdapter(ExternalToolAdapter):
    name = "waybackurls"
    title = "waybackurls"
    homepage = "https://github.com/tomnomnom/waybackurls"
    binary = "waybackurls"
    version_args = ("-h",)
    pinned_version = "0.1.0"
    install = {"go": "github.com/tomnomnom/waybackurls"}
    capabilities = _PASSIVE

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        doms = _domains(ctx)
        if doms:
            argv = [binary, "-dates"]
            if not ctx.options.get("include_subdomains"):
                argv.append("-no-subs")
            yield argv, ("\n".join(doms) + "\n").encode()

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        parts = line.strip().split(" ", 1)
        ts, url = (parse_ts(parts[0]), parts[1]) if len(parts) == 2 else (None, parts[0])
        if looks_like_url(url):
            yield url_event(self.name, url, Classification.HISTORICAL, ts=ts)


class SubfinderAdapter(ExternalToolAdapter):
    name = "subfinder"
    title = "subfinder"
    homepage = "https://github.com/projectdiscovery/subfinder"
    binary = "subfinder"
    version_args = ("-version",)
    pinned_version = "2.6.7"
    install = {"go": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"}
    capabilities = Capabilities(
        stage="passive_discovery", network="third_party", produces=("host",), consumes="domains",
        default_classification=Classification.HISTORICAL,
    )  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for d in _domains(ctx):
            yield [binary, "-d", d, "-silent", "-oJ", "-timeout", "30", "-max-time", "5", "-disable-update-check"], None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        host = d.get("host")
        if isinstance(host, str) and host and " " not in host and "/" not in host:
            yield DiscoveryEvent(source=self.name, kind="host", classification=Classification.HISTORICAL,
                                 host=host.lower().rstrip("."), raw={"upstream": d.get("source"), "input": d.get("input")})  # fmt: skip


class ParamSpiderAdapter(ExternalToolAdapter):
    name = "paramspider"
    title = "ParamSpider"
    homepage = "https://github.com/devanshbatham/ParamSpider"
    binary = "paramspider"
    version_args = ("-h",)
    identity = "paramspider"
    pinned_version = "1.0.1"
    install = {"pipx": "git+https://github.com/devanshbatham/ParamSpider@790eb91"}
    capabilities = Capabilities(
        stage="passive_discovery", network="third_party", produces=("url", "parameter"), consumes="domains",
        default_classification=Classification.HISTORICAL,
    )  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for d in _domains(ctx):
            yield [binary, "-d", d, "-s"], None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        url = line.strip()
        if looks_like_url(url):
            names = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
            # ParamSpider replaces values with the literal FUZZ; only names are meaningful.
            yield url_event(self.name, url.replace("FUZZ", ""), Classification.HISTORICAL,
                            params=[query_param(n, self.name) for n in dict.fromkeys(names)])  # fmt: skip
