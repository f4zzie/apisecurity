from __future__ import annotations

from collections.abc import Iterable

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.tools._util import loads, looks_like_url, parse_ts, rate, target_args, threads, url_event

_CRAWL = Capabilities(stage="active_discovery", network="target", scope_enforcement="proxy", produces=("url",))


class KatanaAdapter(ExternalToolAdapter):
    name = "katana"
    title = "Katana"
    homepage = "https://github.com/projectdiscovery/katana"
    binary = "katana"
    version_args = ("-version",)
    pinned_version = "1.1.2"
    install = {"go": "github.com/projectdiscovery/katana/cmd/katana"}
    capabilities = _CRAWL

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for target in target_args(ctx):
            argv = [
                binary, "-u", target, "-jsonl", "-silent", "-no-color", "-d", str(ctx.limits.crawl_depth),
                "-rate-limit", str(rate(ctx)), "-concurrency", str(threads(ctx)),
                "-timeout", str(int(ctx.limits.read_timeout)), "-field-scope", "fqdn", "-js-crawl",
                "-crawl-duration", f"{int(min(self.timeout, 600))}s",
            ]  # fmt: skip
            if ctx.proxy_url:
                argv += ["-proxy", ctx.proxy_url]
            yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        req = d.get("request") or {}
        resp = d.get("response") or {}
        url = req.get("endpoint") or req.get("url")
        if not isinstance(url, str) or not looks_like_url(url):
            return
        status = resp.get("status_code")
        yield url_event(
            self.name, url, Classification.OBSERVED, method=req.get("method") or "GET",
            status=status if isinstance(status, int) else None, ts=parse_ts(d.get("timestamp")),
            raw={"tag": req.get("tag"), "attribute": req.get("attribute"), "found_in": req.get("source")},
        )  # fmt: skip


class HakrawlerAdapter(ExternalToolAdapter):
    name = "hakrawler"
    title = "Hakrawler"
    homepage = "https://github.com/hakluke/hakrawler"
    binary = "hakrawler"
    version_args = ("-h",)
    identity = "hakrawler"
    pinned_version = "2.1"
    install = {"go": "github.com/hakluke/hakrawler"}
    capabilities = _CRAWL

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        argv = [binary, "-json", "-u", "-d", str(ctx.limits.crawl_depth), "-t", str(threads(ctx)),
                "-timeout", str(int(ctx.limits.read_timeout))]  # fmt: skip
        if ctx.proxy_url:
            argv += ["-proxy", ctx.proxy_url]
        yield argv, ("\n".join(target_args(ctx)) + "\n").encode()

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        url = d.get("URL") or d.get("url")
        if isinstance(url, str) and looks_like_url(url):
            src = str(d.get("Source") or d.get("source") or "")
            cls = Classification.JAVASCRIPT_REFERENCE if src == "script" and not url.endswith(".js") else Classification.OBSERVED
            yield url_event(self.name, url, cls, raw={"found_as": src, "where": d.get("Where")})


class GoSpiderAdapter(ExternalToolAdapter):
    name = "gospider"
    title = "GoSpider"
    homepage = "https://github.com/jaeles-project/gospider"
    binary = "gospider"
    version_args = ("--version",)
    pinned_version = "1.1.6"
    install = {"go": "github.com/jaeles-project/gospider"}
    # other-source lookups (wayback etc.) are left off: passive sources have their own adapters
    capabilities = _CRAWL

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for target in target_args(ctx):
            argv = [binary, "-s", target, "--json", "-q", "-d", str(ctx.limits.crawl_depth),
                    "-c", str(threads(ctx)), "-t", "1", "-m", str(int(ctx.limits.read_timeout)),
                    "-k", str(max(1, int(1 / max(ctx.limits.per_host_rps, 0.1)))), "--no-redirect"]  # fmt: skip
            if ctx.proxy_url:
                argv += ["-p", ctx.proxy_url]
            yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        url = d.get("output")
        if not isinstance(url, str) or not looks_like_url(url):
            return
        kind = str(d.get("type") or "")
        cls = Classification.JAVASCRIPT_REFERENCE if kind in ("linkfinder", "javascript") and not url.endswith(".js") else Classification.OBSERVED
        status = d.get("status")
        yield url_event(self.name, url, cls, status=status if isinstance(status, int) and status else None,
                        raw={"type": kind, "found_in": d.get("source")})  # fmt: skip
