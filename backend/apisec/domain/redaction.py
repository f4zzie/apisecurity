"""Secret and PII redaction applied before persistence, logging, reporting or model submission."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = frozenset(
    {
        "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key",
        "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token", "x-access-token",
        "x-refresh-token", "x-session-id", "x-goog-api-key", "private-token",
    }
)  # fmt: skip

SENSITIVE_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret"
    r"|authorization|auth|credential|session(id)?|jwt|bearer|signature|otp|pin|cvv|ssn)$",
    re.I,
)

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")),
    ("bearer", re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("generic_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "kv_secret",
        # No leading `[\w-]*` and a bounded suffix: matching stays linear on long unbroken input
        # (response bodies are target-controlled). The key's prefix is simply left outside the match.
        re.compile(
            r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w-]{0,64}[\"']?"
            r"\s*[:=]\s*)([\"']?)([^\s\"'&,;}{]{4,})(\2)"
        ),
    ),
]

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "us_ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "phone": re.compile(r"(?<!\d)\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}(?!\d)"),
}


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass
class Redactor:
    pii: tuple[str, ...] = ("email", "credit_card", "us_ssn")
    extra_patterns: tuple[str, ...] = ()
    extra_keys: tuple[str, ...] = ()
    known_secrets: tuple[str, ...] = ()  # literal credential values in use by this scan
    counts: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._extra = [re.compile(p) for p in self.extra_patterns]
        self._keys = {k.lower() for k in self.extra_keys}
        self._known = sorted((s for s in self.known_secrets if s and len(s) >= 6), key=len, reverse=True)

    def _hit(self, kind: str) -> None:
        self.counts[kind] = self.counts.get(kind, 0) + 1

    def is_sensitive_key(self, key: str) -> bool:
        k = key.lower()
        return k in SENSITIVE_HEADERS or k in self._keys or bool(SENSITIVE_KEY.search(k))

    def text(self, value: str) -> str:
        if not value:
            return value
        for secret in self._known:
            if secret in value:
                self._hit("known_secret")
                value = value.replace(secret, REDACTED)
        for name, pat in _PATTERNS:
            if name == "kv_secret":
                value, n = pat.subn(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(4)}", value)
            else:
                value, n = pat.subn(REDACTED, value)
            if n:
                self.counts[name] = self.counts.get(name, 0) + n
        for pat in self._extra:
            value, n = pat.subn(REDACTED, value)
            if n:
                self.counts["custom"] = self.counts.get("custom", 0) + n
        for name in self.pii:
            pat = PII_PATTERNS[name]
            if name == "credit_card":

                def cc(m: re.Match[str]) -> str:
                    digits = re.sub(r"\D", "", m.group(0))
                    if 13 <= len(digits) <= 19 and _luhn(digits):
                        self._hit("credit_card")
                        return REDACTED
                    return m.group(0)

                value = pat.sub(cc, value)
            else:
                value, n = pat.subn(REDACTED, value)
                if n:
                    self.counts[name] = self.counts.get(name, 0) + n
        return value

    def headers(self, headers: dict[str, str] | list[tuple[str, str]]) -> dict[str, str]:
        items = headers.items() if isinstance(headers, dict) else headers
        out: dict[str, str] = {}
        for k, v in items:
            if self.is_sensitive_key(k):
                self._hit("header")
                out[k] = REDACTED
            else:
                out[k] = self.text(str(v))
        return out

    def data(self, value: Any, _depth: int = 0) -> Any:
        if _depth > 40:
            return REDACTED
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                if isinstance(k, str) and self.is_sensitive_key(k) and not isinstance(v, (dict, list)):
                    self._hit("field")
                    out[k] = REDACTED
                else:
                    out[k] = self.data(v, _depth + 1)
            return out
        if isinstance(value, list):
            return [self.data(v, _depth + 1) for v in value]
        if isinstance(value, str):
            return self.text(value)
        return value

    def body(self, body: str, content_type: str = "") -> str:
        if not body:
            return body
        if "json" in content_type.lower() or body.lstrip()[:1] in "{[":
            try:
                return json.dumps(self.data(json.loads(body)), ensure_ascii=False)
            except (ValueError, RecursionError):
                pass
        return self.text(body)

    def url(self, url: str) -> str:
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

        try:
            parts = urlsplit(url)
        except ValueError:
            return self.text(url)
        query = [(k, REDACTED if self.is_sensitive_key(k) else self.text(v)) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        netloc = parts.netloc.split("@")[-1]
        return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query, safe="[]"), ""))


def secret_reference(value: str) -> str:
    """A stable, non-reversible reference to a secret value for correlation without disclosure."""
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:16]
