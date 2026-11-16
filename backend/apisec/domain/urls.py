"""URL normalisation. Original values are always kept by callers; this module only derives."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlsplit

import idna

DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_PCT = re.compile(r"%([0-9a-fA-F]{2})")
_CTL = re.compile(r"[\x00-\x20\x7f]")
MAX_URL_LENGTH = 8192


class UrlError(ValueError):
    pass


@dataclass(frozen=True)
class NormalizedUrl:
    original: str
    scheme: str
    host: str  # lower-case, IDNA A-label, IPv6 without brackets
    port: int
    path: str
    query: str  # raw query string, order preserved
    has_userinfo: bool = False

    @property
    def is_default_port(self) -> bool:
        return DEFAULT_PORT.get(self.scheme) == self.port

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.is_default_port else f"{host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    @property
    def canonical(self) -> str:
        """Canonical resource URL: no query, no fragment."""
        return f"{self.origin}{self.path}"

    @property
    def canonical_with_query(self) -> str:
        return f"{self.canonical}?{self.query}" if self.query else self.canonical

    @property
    def query_params(self) -> list[tuple[str, str]]:
        return parse_qsl(self.query, keep_blank_values=True)


def normalize_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host:
        raise UrlError("empty host")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host)
        if getattr(ip, "scope_id", None):
            raise UrlError("IPv6 zone identifiers are not allowed")
        return str(ip.ipv4_mapped) if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else str(ip)
    except UrlError:
        raise
    except ValueError:
        pass
    if "%" in host or _CTL.search(host) or any(c in host for c in "/\\@#?"):
        raise UrlError("illegal character in host")
    if host.isascii():
        return host
    try:
        return idna.encode(host, uts46=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise UrlError(f"invalid internationalised host: {exc}") from exc


def normalize_path(path: str) -> str:
    """RFC 3986 dot-segment removal and percent-encoding normalisation.

    Empty segments (``//``) and trailing slashes are preserved: servers may treat them
    differently. Encoded slashes (%2F) stay encoded so they never become separators.
    """
    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    out: list[str] = []
    segments = path.split("/")[1:]
    for i, seg in enumerate(segments):
        norm = _normalize_pct(seg)
        plain = norm.lower().replace("%2e", ".")
        last = i == len(segments) - 1
        if plain == ".":
            if last:
                out.append("")
            continue
        if plain == "..":
            if out:
                out.pop()
            if last:
                out.append("")
            continue
        out.append(norm)
    return "/" + "/".join(out)


def _normalize_pct(segment: str) -> str:
    def repl(m: re.Match[str]) -> str:
        byte = int(m.group(1), 16)
        return chr(byte) if byte in _UNRESERVED else f"%{byte:02X}"

    segment = _PCT.sub(repl, segment)
    # Encode anything that is not legal in a path segment; keep existing escapes.
    return quote(segment, safe="%!$&'()*+,;=:@-._~")


def normalize_url(url: str, base: str | None = None) -> NormalizedUrl:
    original = url
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise UrlError("URL too long")
    if _CTL.search(url):
        raise UrlError("control or whitespace character in URL")
    if "\\" in url.split("?", 1)[0]:
        raise UrlError("backslash in URL")
    if base is not None:
        from urllib.parse import urljoin

        url = urljoin(base, url)
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UrlError(str(exc)) from exc
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORT:
        raise UrlError(f"unsupported scheme {scheme!r}")
    if not parts.netloc:
        raise UrlError("missing host")
    try:
        raw_port = parts.port
        raw_host = parts.hostname
    except ValueError as exc:
        raise UrlError(str(exc)) from exc
    if not raw_host:
        raise UrlError("missing host")
    host = normalize_host(unquote_to_bytes(raw_host).decode("utf-8", "strict") if "%" in raw_host else raw_host)
    port = raw_port if raw_port is not None else DEFAULT_PORT[scheme]
    if not 0 < port < 65536:
        raise UrlError("invalid port")
    return NormalizedUrl(
        original=original,
        scheme=scheme,
        host=host,
        port=port,
        path=normalize_path(parts.path),
        query=parts.query,
        has_userinfo="@" in parts.netloc,
    )
