"""Headless-browser discovery with Playwright.

The browser is forced through the scope proxy, so page scripts cannot make it reach anything the
policy forbids. Pages are driven read-only: navigation and observation, no form submission.
"""

from __future__ import annotations

import shutil
from collections.abc import AsyncIterator
from urllib.parse import parse_qsl

from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.errors import AdapterUnavailable
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.base import AdapterContext, Availability, Capabilities, NativeAdapter
from apisec.recon.tools._util import url_event


def body_param_names(post_data: str | None, content_type: str) -> list[str]:
    """Names only: request bodies captured in a browser session may contain credentials."""
    if not post_data:
        return []
    if "json" in content_type:
        import json

        try:
            data = json.loads(post_data)
        except ValueError:
            return []
        return [str(k) for k in data][:100] if isinstance(data, dict) else []
    if "x-www-form-urlencoded" in content_type:
        return [k for k, _ in parse_qsl(post_data, keep_blank_values=True)][:100]
    return []


class PlaywrightAdapter(NativeAdapter):
    name = "playwright"
    title = "Playwright headless browser"
    homepage = "https://playwright.dev/python/"
    timeout = 600.0
    capabilities = Capabilities(stage="browser_discovery", network="target", scope_enforcement="proxy")

    async def availability(self) -> Availability:
        try:
            import playwright  # noqa: F401
            from playwright._repo_version import version
        except ImportError:
            return Availability(False, reason="python package 'playwright' is not installed (pip install apisec[browser])")
        exe = self._system_browser()
        return Availability(True, version, exe or "playwright-managed chromium")

    @staticmethod
    def _system_browser() -> str | None:
        return next((p for n in ("chromium", "chromium-browser", "google-chrome") if (p := shutil.which(n))), None)

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        try:
            from playwright.async_api import Error as PwError
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise AdapterUnavailable("playwright is not installed", adapter=self.name) from exc
        proxy_url = ctx.host_proxy_url or ctx.proxy_url
        if not proxy_url:
            raise AdapterUnavailable("browser discovery requires the scope proxy", adapter=self.name)
        auth = ctx.auth.get(str(ctx.options.get("auth_context", "")))
        max_pages = int(ctx.options.get("max_pages", 15))
        events: list[DiscoveryEvent] = []

        def on_request(req) -> None:  # type: ignore[no-untyped-def]
            if req.resource_type not in ("xhr", "fetch", "document", "script", "websocket", "eventsource"):
                return
            ctype = (req.headers or {}).get("content-type", "")
            params = [ParameterSpec(n, ParamLocation.BODY, source=self.name) for n in body_param_names(req.post_data, ctype)]
            events.append(url_event(
                self.name, req.url, Classification.OBSERVED, method=req.method, params=params,
                raw={"resource_type": req.resource_type, "page": req.frame.url if req.frame else None,
                     "request_content_type": ctype, "auth_context": auth.name if auth else None},
            ))  # fmt: skip

        async with async_playwright() as pw:
            launch: dict = {"headless": True, "proxy": {"server": proxy_url, "bypass": "<-loopback>"},
                            "args": ["--disable-background-networking", "--disable-sync", "--no-first-run",
                                     "--disable-component-update", "--disable-extensions"]}  # fmt: skip
            exe = self._system_browser()
            if exe and ctx.options.get("use_system_browser", True):
                launch["executable_path"] = exe
            try:
                browser = await pw.chromium.launch(**launch)
            except PwError as exc:
                raise AdapterUnavailable(f"could not launch chromium: {str(exc)[:200]}", adapter=self.name) from exc
            try:
                context = await browser.new_context(
                    ignore_https_errors=False, service_workers="block", accept_downloads=False,
                    extra_http_headers=dict(auth.headers) if auth else None, user_agent="APIsec-browser/0.1",
                )  # fmt: skip
                context.set_default_timeout(ctx.limits.total_timeout * 1000)
                context.on("request", on_request)
                todo, seen = list(ctx.targets), set[str]()
                while todo and len(seen) < max_pages:
                    ctx.cancel.raise_if_cancelled()
                    url = todo.pop(0)
                    if url in seen or not ctx.in_scope(url):
                        continue
                    seen.add(url)
                    page = await context.new_page()
                    page.on("dialog", lambda d: d.dismiss())
                    try:
                        await page.goto(url, wait_until="networkidle", timeout=ctx.limits.total_timeout * 1000)
                        hrefs = await page.eval_on_selector_all("a[href]", "els => els.slice(0, 200).map(e => e.href)")
                        todo.extend(h for h in hrefs if isinstance(h, str) and h.startswith("http") and ctx.in_scope(h))
                    except PwError as exc:
                        ctx.notes.append(f"playwright: {str(exc).splitlines()[0][:160]}")
                    finally:
                        await page.close()
                    while events:
                        yield events.pop(0)
            finally:
                await browser.close()
        while events:
            yield events.pop(0)
