"""Route and parameter discovery by guessing. Everything found here is `guessed` until APIsec's
own validator confirms it. Runs only in profiles that enable active discovery, within budgets."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.tools._util import loads, looks_like_url, rate, target_args, threads, url_event

_GUESS = Capabilities(
    stage="active_discovery", network="target", scope_enforcement="proxy", produces=("url",),
    default_classification=Classification.GUESSED, requires_explicit_enable=True,
)  # fmt: skip


def wordlist(ctx: AdapterContext, default: str) -> Path:
    name = str(ctx.options.get("wordlist", default))
    path = (ctx.wordlist_dir / Path(name).name).resolve()  # basename only: no traversal out of the wordlist dir
    if not path.is_file():
        raise FileNotFoundError(f"wordlist {path.name} not found in {ctx.wordlist_dir}")
    return path


def budget_cap(ctx: AdapterContext) -> int:
    """Seconds a guesser may run so that rate x time stays inside the remaining request budget."""
    return max(5, min(int(ctx.budget.remaining / max(rate(ctx), 1)), 900))


class FfufAdapter(ExternalToolAdapter):
    name = "ffuf"
    title = "ffuf"
    homepage = "https://github.com/ffuf/ffuf"
    binary = "ffuf"
    version_args = ("-V",)
    capabilities = _GUESS

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        wl = wordlist(ctx, "api-routes-small.txt")
        for target in target_args(ctx, 10):
            argv = [binary, "-u", target.rstrip("/") + "/FUZZ", "-w", str(wl), "-json", "-s", "-noninteractive",
                    "-ac", "-rate", str(rate(ctx)), "-t", str(threads(ctx)), "-timeout", str(int(ctx.limits.read_timeout)),
                    "-maxtime", str(budget_cap(ctx)), "-mc", "200-299,301,302,307,401,403,405"]  # fmt: skip
            if ctx.proxy_url:
                argv += ["-x", ctx.proxy_url]
            yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        url = d.get("url")
        if isinstance(url, str) and looks_like_url(url):
            status = d.get("status")
            yield url_event(self.name, url, Classification.GUESSED, method="GET",
                            status=status if isinstance(status, int) else None,
                            raw={"length": d.get("length"), "words": d.get("words"), "redirect": d.get("redirectlocation")})  # fmt: skip


class FeroxbusterAdapter(ExternalToolAdapter):
    name = "feroxbuster"
    title = "feroxbuster"
    homepage = "https://github.com/epi052/feroxbuster"
    binary = "feroxbuster"
    version_args = ("--version",)
    capabilities = _GUESS

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        wl = wordlist(ctx, "api-routes-small.txt")
        for target in target_args(ctx, 10):
            argv = [binary, "-u", target, "-w", str(wl), "--json", "--silent", "--no-state", "--dont-extract-links",
                    "--methods", "GET", "--rate-limit", str(rate(ctx)), "--threads", str(threads(ctx)),
                    "--depth", str(min(ctx.limits.crawl_depth, 2)), "--timeout", str(int(ctx.limits.read_timeout)),
                    "--time-limit", f"{budget_cap(ctx)}s", "--auto-bail"]  # fmt: skip
            if ctx.proxy_url:
                argv += ["--proxy", ctx.proxy_url]
            yield argv, None

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        if d.get("type") != "response":
            return
        url = d.get("url")
        if isinstance(url, str) and looks_like_url(url):
            status = d.get("status")
            yield url_event(self.name, url, Classification.GUESSED, method=d.get("method") or "GET",
                            status=status if isinstance(status, int) else None,
                            raw={"length": d.get("content_length"), "wildcard": d.get("wildcard")})  # fmt: skip


class KiterunnerAdapter(ExternalToolAdapter):
    """Kiterunner has no proxy option (fasthttp), so scope can only be enforced on its inputs."""

    name = "kiterunner"
    title = "Kiterunner"
    homepage = "https://github.com/assetnote/kiterunner"
    binary = "kr"
    alt_binaries = ("kiterunner",)
    version_args = ("version",)
    capabilities = Capabilities(
        stage="active_discovery", network="target", scope_enforcement="preflight", produces=("url",),
        default_classification=Classification.GUESSED, requires_explicit_enable=True,
    )  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        from apisec.infrastructure.net.broker import USER_AGENT

        wl = wordlist(ctx, "api-routes-small.txt")
        for target in target_args(ctx, 10):
            # Kiterunner's defaults add "X-Forwarded-For: 127.0.0.1" (an IP allow-list bypass trick)
            # and impersonate Chrome. An explicit -H replaces the default header list entirely.
            yield [binary, "brute", target, "-w", str(wl), "-o", "json", "-x", str(threads(ctx)),
                   "-j", "1", "--delay", f"{int(1000 / max(rate(ctx), 1))}ms", "--max-redirects", "0",
                   "--fail-status-codes", "400,404,500,502,503", "-H", f"User-Agent: {USER_AGENT}",
                   "--user-agent", USER_AGENT, "-q"], None  # fmt: skip

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        """One JSON object per hit (kr v1.0.2):
        {"method":"GET","target":"http://host:port/","path":"/api/v1/items","responses":[{"uri":"","sc":200,"len":272}]}
        Log records (level/message) arrive on stderr and are not parsed here.
        """
        d = loads(line)
        target, path = d.get("target"), d.get("path")
        if not isinstance(target, str) or not isinstance(path, str) or not path.startswith("/") or "level" in d:
            return
        url = target.rstrip("/") + path
        if not looks_like_url(url):
            return
        resps = d.get("responses") if isinstance(d.get("responses"), list) else []
        first = resps[0] if resps and isinstance(resps[0], dict) else {}
        status = first.get("sc")
        method = d.get("method") if isinstance(d.get("method"), str) else "GET"
        yield url_event(self.name, url, Classification.GUESSED, method=method,
                        status=status if isinstance(status, int) else None, raw={"length": first.get("len")})  # fmt: skip


class ArjunAdapter(ExternalToolAdapter):
    name = "arjun"
    title = "Arjun"
    homepage = "https://github.com/s0md3v/Arjun"
    binary = "arjun"
    version_args = ("-h",)
    identity = "arjun"
    capabilities = Capabilities(
        stage="active_discovery", network="target", scope_enforcement="proxy_env", produces=("parameter",),
        consumes="urls", default_classification=Classification.GUESSED, requires_explicit_enable=True,
    )  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        from apisec.recon.tools._util import write_list

        urls = [u.split("?")[0] for u in ctx.urls if ctx.in_scope(u)][: int(ctx.options.get("max_urls", 20))]
        if not urls:
            return
        lst = write_list(ctx, "arjun-input.txt", list(dict.fromkeys(urls)))
        yield [binary, "-i", str(lst), "-oJ", str(ctx.workdir / "arjun.json"), "-m", "GET", "-t", str(threads(ctx)),
               "--rate-limit", str(rate(ctx)), "-T", str(int(ctx.limits.read_timeout)), "-q"], None  # fmt: skip

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        return ()

    def collect(self, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        out = ctx.workdir / "arjun.json"
        if not out.is_file() or out.stat().st_size > 20 * 1024 * 1024:
            return
        try:
            data = json.loads(out.read_text())
        except ValueError:
            ctx.notes.append("arjun: output file was not valid JSON")
            return
        if not isinstance(data, dict):
            return
        for url, info in data.items():
            if not (isinstance(info, dict) and looks_like_url(url)):
                continue
            names = [p for p in info.get("params") or [] if isinstance(p, str)]
            if names:
                yield DiscoveryEvent(
                    source=self.name, kind="parameter", classification=Classification.GUESSED, url=url,
                    method=str(info.get("method") or "GET").upper(),
                    parameters=[ParameterSpec(n, ParamLocation.QUERY, source=self.name) for n in names],
                )  # fmt: skip
