from __future__ import annotations

from collections import deque
from collections.abc import AsyncIterator

from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.errors import ApisecError, BudgetExceeded, ScanCancelled
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.domain.urls import UrlError, normalize_url
from apisec.recon.base import AdapterContext, Capabilities, NativeAdapter
from apisec.recon.native.html import extract_links
from apisec.recon.native.jsanalysis import extract_js_endpoints
from apisec.recon.tools._util import url_event

_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".pdf", ".zip",
             ".mp4", ".webp", ".gz")  # fmt: skip


class NativeCrawler(NativeAdapter):
    """Breadth-first crawler that sends every request through the scope-aware broker."""

    name = "apisec-crawler"
    title = "APIsec crawler"
    capabilities = Capabilities(stage="active_discovery", network="target", scope_enforcement="broker")

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        assert ctx.broker is not None, "crawler requires the request broker"
        max_pages = int(ctx.options.get("max_pages", 200))
        auth = ctx.auth.get(str(ctx.options.get("auth_context", "")))
        queue: deque[tuple[str, int]] = deque((t, 0) for t in ctx.targets)
        seen: set[str] = set()
        fetched = 0
        while queue and fetched < max_pages:
            url, depth = queue.popleft()
            try:
                n = normalize_url(url)
            except UrlError:
                continue
            key = n.canonical_with_query
            if key in seen:
                continue
            seen.add(key)
            if not ctx.in_scope(key):
                yield url_event(self.name, url, Classification.OBSERVED, raw={"fetched": False, "out_of_scope": True})
                continue
            if n.path.lower().endswith(_SKIP_EXT):
                yield url_event(self.name, key, Classification.OBSERVED, raw={"fetched": False, "static": True})
                continue
            try:
                resp = await ctx.broker.get(key, purpose="crawl", auth=auth, max_bytes=1024 * 1024)
            except (BudgetExceeded, ScanCancelled):
                raise
            except ApisecError as exc:
                ctx.notes.append(f"crawler: {exc.code} for {n.canonical}")
                continue
            fetched += 1
            yield url_event(self.name, key, Classification.OBSERVED, method="GET", status=resp.status,
                            raw={"fetched": True, "content_type": resp.content_type, "depth": depth,
                                 "auth_context": resp.auth_context})  # fmt: skip
            if resp.blocked_redirect:
                yield url_event(self.name, resp.blocked_redirect["location"], Classification.OBSERVED,
                                raw={"fetched": False, "blocked_redirect": resp.blocked_redirect["reason"]})  # fmt: skip
            if depth >= ctx.limits.crawl_depth:
                continue
            ctype = resp.content_type
            if "html" in ctype:
                page = extract_links(resp.text, resp.url)
                for link in page.links + page.scripts:
                    queue.append((link, depth + 1))
                for form in page.forms:
                    loc = ParamLocation.QUERY if form.method == "GET" else ParamLocation.BODY
                    yield url_event(self.name, form.action, Classification.OBSERVED, method=form.method,
                                    params=[ParameterSpec(f, loc, source=self.name) for f in form.fields],
                                    raw={"fetched": False, "form": True, "found_in": resp.url})  # fmt: skip
                for script in page.inline_scripts:
                    for ref, method, how in extract_js_endpoints(script, resp.url):
                        yield url_event(self.name, ref, Classification.JAVASCRIPT_REFERENCE, method=method,
                                        raw={"js": resp.url, "how": "inline:" + how})  # fmt: skip
