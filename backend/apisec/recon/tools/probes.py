from __future__ import annotations

from collections.abc import Iterable

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.tools._util import loads, looks_like_url, parse_ts, rate, threads, url_event, write_list


class PdHttpxAdapter(ExternalToolAdapter):
    """ProjectDiscovery httpx, run as `httpx-toolkit` (the name distributions package it under).

    The Python `httpx` CLI shares the plain name, so that is tried last and only accepted when the
    identity check confirms it is the ProjectDiscovery program.
    """

    name = "httpx"
    title = "ProjectDiscovery httpx"
    homepage = "https://github.com/projectdiscovery/httpx"
    binary = "httpx-toolkit"
    alt_binaries = ("pd-httpx", "httpx")
    version_args = ("-version",)
    identity = "projectdiscovery"
    capabilities = Capabilities(
        stage="active_discovery", network="target", scope_enforcement="proxy", produces=("url", "host"), consumes="urls",
    )  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        urls = [u for u in (ctx.urls or ctx.targets) if ctx.in_scope(u)][:5000]
        if not urls:
            return
        lst = write_list(ctx, "httpx-input.txt", urls)
        argv = [binary, "-l", str(lst), "-json", "-silent", "-no-color", "-status-code", "-title", "-tech-detect",
                "-content-type", "-rate-limit", str(rate(ctx)), "-threads", str(threads(ctx)),
                "-timeout", str(int(ctx.limits.read_timeout)), "-retries", "1", "-no-fallback",
                "-disable-update-check"]  # fmt: skip
        if ctx.proxy_url:
            argv += ["-http-proxy", ctx.proxy_url]
        yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        url = d.get("url")
        if isinstance(url, str) and looks_like_url(url) and not d.get("failed"):
            status = d.get("status_code")
            yield url_event(
                self.name, url, Classification.OBSERVED, method=d.get("method") or "GET",
                status=status if isinstance(status, int) else None, ts=parse_ts(d.get("timestamp")),
                raw={"title": d.get("title"), "tech": d.get("tech"), "webserver": d.get("webserver"),
                     "content_type": d.get("content_type"), "probe": True},
            )  # fmt: skip
