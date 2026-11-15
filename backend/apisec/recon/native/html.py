"""Tolerant HTML link/form extraction with the standard library parser. Nothing is executed."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin


@dataclass
class Form:
    action: str
    method: str
    fields: list[str] = field(default_factory=list)


@dataclass
class PageLinks:
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    title: str = ""


_LINK_ATTRS = {"a": "href", "link": "href", "area": "href", "iframe": "src", "frame": "src", "img": "src",
               "source": "src", "embed": "src"}  # fmt: skip


class _Parser(HTMLParser):
    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.out = PageLinks()
        self._form: Form | None = None
        self._in_script = False
        self._in_title = False

    def _abs(self, value: str | None) -> str | None:
        if not value:
            return None
        value = value.strip()
        if value.startswith(("javascript:", "mailto:", "tel:", "data:", "#", "blob:")):
            return None
        try:
            return urljoin(self.base, value)
        except ValueError:
            return None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"] or "")
        elif tag == "script":
            src = self._abs(a.get("src"))
            if src:
                self.out.scripts.append(src)
            else:
                self._in_script = True
        elif tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = Form(self._abs(a.get("action")) or self.base, (a.get("method") or "GET").upper())
            self.out.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None and a.get("name"):
            self._form.fields.append(a["name"] or "")
        elif tag in _LINK_ATTRS:
            url = self._abs(a.get(_LINK_ATTRS[tag]))
            if url:
                self.out.links.append(url)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "form":
            self._form = None
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_script and len(self.out.inline_scripts) < 50:
            self.out.inline_scripts.append(data[:200_000])
        elif self._in_title:
            self.out.title = (self.out.title + data).strip()[:200]


def extract_links(html: str, base_url: str) -> PageLinks:
    p = _Parser(base_url)
    try:
        p.feed(html[:5_000_000])
        p.close()
    except Exception:  # noqa: BLE001 - malformed markup from an untrusted server must not stop a crawl
        pass
    return p.out
