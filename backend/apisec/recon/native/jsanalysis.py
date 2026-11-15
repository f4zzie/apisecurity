"""Built-in JavaScript endpoint extraction (static, regex based; scripts are never evaluated)."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterator

from apisec.domain.enums import Classification
from apisec.domain.events import DiscoveryEvent
from apisec.recon.base import AdapterContext, Capabilities, NativeAdapter
from apisec.recon.tools._util import url_event
from apisec.recon.tools.js import resolve_reference

_Q = r"""["'`]"""
_PATHSTR = r"""((?:https?:)?//[^\s"'`<>]{4,300}|/[A-Za-z0-9_\-./~%{}$:@!*+,;=?&\[\]]{1,300})"""
_CALL = re.compile(
    r"""(?:\bfetch|\.(get|post|put|patch|delete|head|options|request|ajax))\s*\(\s*""" + _Q + _PATHSTR, re.I
)
_METHOD_NEAR = re.compile(r"""method\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]""", re.I)
_XHR = re.compile(r"""\.open\s*\(\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]\s*,\s*""" + _Q + _PATHSTR, re.I)
_LITERAL = re.compile(_Q + _PATHSTR + r"(?=" + _Q + r"|\$\{)")
_INTERESTING = re.compile(r"/(api|v\d+|rest|graphql|gql|rpc|auth|oauth|admin|internal|user|account|service)s?(/|$|\?)", re.I)
_STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webp|html?)(\?|$)", re.I)
_MIME = re.compile(r"^/?(application|text|image|audio|video|multipart|font)/[\w.+-]+$", re.I)


def extract_js_endpoints(source: str, js_url: str) -> Iterator[tuple[str, str | None, str]]:
    """Yield (absolute_url, method or None, how) for references found in JavaScript source."""
    source = source[:5_000_000]
    seen: set[tuple[str, str | None]] = set()

    def emit(ref: str, method: str | None, how: str) -> Iterator[tuple[str, str | None, str]]:
        if _MIME.match(ref) or _STATIC.search(ref):
            return
        url = resolve_reference(ref, js_url)
        if url and (url, method) not in seen:
            seen.add((url, method))
            yield url, method, how

    for m in _XHR.finditer(source):
        yield from emit(m.group(2), m.group(1).upper(), "xhr.open")
    for m in _CALL.finditer(source):
        verb = (m.group(1) or "").lower()
        method = verb.upper() if verb in ("get", "post", "put", "patch", "delete", "head", "options") else None
        if method is None:
            near = _METHOD_NEAR.search(source, m.end(), m.end() + 200)
            method = near.group(1).upper() if near else None
        yield from emit(m.group(2), method, "http-call")
    for m in _LITERAL.finditer(source):
        ref = m.group(1)
        if ref.startswith("/") and not ref.startswith("//") and not _INTERESTING.search(ref):
            continue
        yield from emit(ref, None, "string-literal")


class NativeJsAnalyzer(NativeAdapter):
    name = "apisec-js"
    title = "APIsec JavaScript analyser"
    capabilities = Capabilities(
        stage="js_analysis", network="none", produces=("url",), consumes="js_files",
        default_classification=Classification.JAVASCRIPT_REFERENCE,
    )  # fmt: skip

    async def run(self, ctx: AdapterContext) -> AsyncIterator[DiscoveryEvent]:
        for doc in ctx.js_documents:
            ctx.cancel.raise_if_cancelled()
            try:
                source = doc.path.read_text("utf-8", "replace")
            except OSError:
                continue
            for url, method, how in extract_js_endpoints(source, doc.url):
                yield url_event(self.name, url, Classification.JAVASCRIPT_REFERENCE, method=method,
                                raw={"js": doc.url, "js_sha256": doc.sha256, "how": how})  # fmt: skip
