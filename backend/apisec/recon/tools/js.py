"""JavaScript analysers. They read JS files APIsec already downloaded through the broker; none of
them touches the network, and nothing they read is ever executed."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from urllib.parse import urljoin

from apisec.domain.enums import Classification, ParamLocation
from apisec.domain.events import DiscoveryEvent, ParameterSpec
from apisec.recon.base import AdapterContext, Capabilities, ExternalToolAdapter
from apisec.recon.tools._util import loads, url_event

_JS = Capabilities(
    stage="js_analysis", network="none", produces=("url", "parameter"), consumes="js_files",
    default_classification=Classification.JAVASCRIPT_REFERENCE,
)  # fmt: skip


def resolve_reference(ref: str, js_url: str) -> str | None:
    """Turn a path or URL found in JS into an absolute URL relative to the script's origin."""
    ref = ref.strip().strip("\"'`")
    if not ref or len(ref) > 2048 or any(c in ref for c in " \n\t<>{}|\\^"):
        if "{" not in ref and "$" not in ref:
            return None
        ref = ref.split("${")[0].split("{")[0]  # keep the static prefix of a template literal
        if len(ref) < 2:
            return None
    if ref.startswith(("http://", "https://")):
        return ref
    if ref.startswith("//"):
        return "https:" + ref
    if ref.startswith(("/", "./", "../")) or "/" in ref:
        return urljoin(js_url, ref)
    return None


class _JsFileAdapter(ExternalToolAdapter):
    capabilities = _JS

    def __init__(self) -> None:
        super().__init__()
        self._current_js_url = ""

    def args_for(self, binary: str, path: str) -> list[str]:
        raise NotImplementedError

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        for doc in ctx.js_documents[:500]:
            self._current_js_url = doc.url
            yield self.args_for(binary, str(doc.path)), None


class JsluiceAdapter(_JsFileAdapter):
    name = "jsluice"
    title = "jsluice"
    homepage = "https://github.com/BishopFox/jsluice"
    binary = "jsluice"
    version_args = ("--help",)
    identity = "jsluice"

    def args_for(self, binary: str, path: str) -> list[str]:
        return [binary, "urls", "--resolve-paths", self._current_js_url, path]

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        d = loads(line)
        url = resolve_reference(str(d.get("url") or ""), self._current_js_url)
        if not url:
            return
        params = [ParameterSpec(n, ParamLocation.QUERY, source=self.name) for n in d.get("queryParams") or [] if isinstance(n, str)]
        params += [ParameterSpec(n, ParamLocation.BODY, source=self.name) for n in d.get("bodyParams") or [] if isinstance(n, str)]
        method = d.get("method") if isinstance(d.get("method"), str) else None
        yield url_event(self.name, url, Classification.JAVASCRIPT_REFERENCE, method=method, params=params,
                        raw={"js": self._current_js_url, "type": d.get("type"), "content_type": d.get("contentType")})  # fmt: skip


class LinkFinderAdapter(_JsFileAdapter):
    name = "linkfinder"
    title = "LinkFinder"
    homepage = "https://github.com/GerbenJavado/LinkFinder"
    binary = "linkfinder"
    alt_binaries = ("linkfinder.py",)
    version_args = ("-h",)
    identity = "linkfinder"

    def args_for(self, binary: str, path: str) -> list[str]:
        return [binary, "-i", path, "-o", "cli"]

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        url = resolve_reference(line, self._current_js_url)
        if url:
            yield url_event(self.name, url, Classification.JAVASCRIPT_REFERENCE, raw={"js": self._current_js_url})


class XnLinkFinderAdapter(_JsFileAdapter):
    name = "xnlinkfinder"
    title = "xnLinkFinder"
    homepage = "https://github.com/xnl-h4ck3r/xnLinkFinder"
    binary = "xnLinkFinder"
    alt_binaries = ("xnlinkfinder",)
    version_args = ("--version",)
    identity = "xnlinkfinder"
    capabilities = Capabilities(
        stage="js_analysis", network="none", produces=("url", "parameter"), consumes="js_files",
        default_classification=Classification.JAVASCRIPT_REFERENCE, requires_explicit_enable=True,
    )  # fmt: skip

    def invocations(self, ctx: AdapterContext, binary: str) -> Iterable[tuple[list[str], bytes | None]]:
        """One run per script.

        xnLinkFinder reads a single *file* given to -i as a list of URLs to crawl, so each script is
        placed alone in its own directory. And whenever stdin is not a terminal (always, under
        APIsec) it takes its input from stdin and ignores -i, so the directory is passed on stdin.
        """
        import shutil
        from urllib.parse import urlsplit

        for i, doc in enumerate(ctx.js_documents[:500]):
            self._current_js_url = doc.url
            folder = ctx.workdir / "xnlinkfinder" / f"{i:04d}"
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(doc.path, folder / "script.js")
            host = urlsplit(doc.url).hostname or ""
            # 8.x requires a scope filter; the script's own host keeps output to in-scope references.
            # Parameters go to a file: printed on stdout they would be indistinguishable from links.
            argv = [binary, "-o", "cli", "-op", str(folder / "parameters.txt"), "-nb", "-sf", host]
            yield argv, f"{folder}\n".encode()

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        candidate = line.strip().split(" [")[0]
        # Links only: absolute URLs or paths. Progress text and anything else is ignored.
        if not candidate.startswith(("/", "http://", "https://")) or " " in candidate:
            return
        url = resolve_reference(candidate, self._current_js_url)
        if url:
            yield url_event(self.name, url, Classification.JAVASCRIPT_REFERENCE, raw={"js": self._current_js_url})


class SecretFinderAdapter(_JsFileAdapter):
    """Emits secret *indicators*: the kind and a salted-free digest reference, never the value."""

    name = "secretfinder"
    title = "SecretFinder"
    homepage = "https://github.com/m4ll0k/SecretFinder"
    binary = "secretfinder"
    alt_binaries = ("SecretFinder.py", "SecretFinder")
    version_args = ("-h",)
    identity = "secretfinder"
    capabilities = Capabilities(
        stage="js_analysis", network="none", produces=("secret_indicator",), consumes="js_files",
        default_classification=Classification.JAVASCRIPT_REFERENCE,
    )  # fmt: skip

    def args_for(self, binary: str, path: str) -> list[str]:
        return [binary, "-i", path, "-o", "cli"]

    def parse_line(self, line: str, ctx: AdapterContext) -> Iterable[DiscoveryEvent]:
        if "->" not in line:
            return
        kind, _, value = line.partition("->")
        value = value.strip()
        if not value:
            return
        yield DiscoveryEvent(
            source=self.name, kind="secret_indicator", classification=Classification.JAVASCRIPT_REFERENCE,
            url=self._current_js_url,
            raw={"secret_kind": kind.strip()[:80], "length": len(value),
                 "value_ref": "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:16]},
        )  # fmt: skip
