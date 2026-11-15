"""Path-template inference. A template is only inferred when evidence supports it."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_INT = re.compile(r"^\d{1,19}$")
_HEX = re.compile(r"^[0-9a-f]{16,64}$", re.I)
_ULID = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_PLACEHOLDER = re.compile(r"^(\{[^{}/]+\}|:[A-Za-z_][A-Za-z0-9_]*|<[^<>/]+>)$")
_VERSION = re.compile(r"^v\d+$", re.I)


@dataclass(frozen=True)
class TemplateResult:
    template: str
    evidence: str  # none | spec | uuid_segment | sibling_values | declared_placeholder


def segment_kind(segment: str) -> str | None:
    """Return the identifier kind a path segment looks like, or None for a literal."""
    if _VERSION.match(segment):
        return None
    if _UUID.match(segment):
        return "uuid"
    if _INT.match(segment):
        return "int"
    if _ULID.match(segment):
        return "ulid"
    if _HEX.match(segment):
        return "hex"
    return None


def normalize_placeholders(path: str) -> str:
    """Rewrite :id and <id> style placeholders (router sources, JS) to {id}."""
    out = []
    for seg in path.split("/"):
        if _PLACEHOLDER.match(seg) and not seg.startswith("{"):
            seg = "{" + seg.strip(":<>") + "}"
        out.append(seg)
    return "/".join(out)


def has_placeholders(path: str) -> bool:
    return any(s.startswith("{") and s.endswith("}") for s in path.split("/"))


def template_regex(template: str) -> re.Pattern[str]:
    parts = []
    for seg in template.split("/"):
        parts.append("[^/]+" if seg.startswith("{") and seg.endswith("}") else re.escape(seg))
    return re.compile("^" + "/".join(parts) + "$")


def match_template(path: str, templates: list[str]) -> str | None:
    """Match a concrete path to the most specific known template (fewest placeholders)."""
    best: tuple[int, str] | None = None
    for t in templates:
        if not has_placeholders(t):
            if t == path:
                return t
            continue
        if template_regex(t).match(path):
            score = sum(1 for s in t.split("/") if s.startswith("{"))
            if best is None or score < best[0]:
                best = (score, t)
    return best[1] if best else None


def infer_templates(paths: list[str], known_templates: list[str] | None = None) -> dict[str, TemplateResult]:
    """Map each concrete path to a template.

    Evidence rules, strongest first:
      1. the path matches a template declared by a specification or router source;
      2. the path already contains placeholders;
      3. a segment is a UUID (structurally an identifier on its own);
      4. two or more distinct identifier-like values were seen in the same position under the
         same parent path.
    A single ``/users/123`` is left literal: one integer is not evidence of a parameter.
    """
    known = list(known_templates or [])
    result: dict[str, TemplateResult] = {}
    pending: list[str] = []
    for p in dict.fromkeys(paths):
        np = normalize_placeholders(p)
        if has_placeholders(np):
            result[p] = TemplateResult(np, "declared_placeholder")
            continue
        t = match_template(p, known)
        if t is not None and has_placeholders(t):
            result[p] = TemplateResult(t, "spec")
            continue
        pending.append(p)

    # position evidence: (segment count, index, other segments with id-like ones masked) -> values
    groups: dict[tuple[int, int, tuple[str, ...]], set[str]] = defaultdict(set)
    split = {p: p.split("/") for p in pending}
    for segs in split.values():
        masked = tuple("\0" if segment_kind(s) else s for s in segs)
        for i, s in enumerate(segs):
            if segment_kind(s):
                groups[(len(segs), i, masked[:i] + ("\0",) + masked[i + 1 :])].add(s)

    for p, segs in split.items():
        masked = tuple("\0" if segment_kind(s) else s for s in segs)
        out, evidence = list(segs), "none"
        for i, s in enumerate(segs):
            kind = segment_kind(s)
            if not kind:
                continue
            siblings = groups[(len(segs), i, masked[:i] + ("\0",) + masked[i + 1 :])]
            if kind == "uuid":
                out[i] = "{uuid}"
                evidence = "uuid_segment" if evidence == "none" else evidence
            elif len(siblings) >= 2:
                out[i] = "{id}"
                evidence = "sibling_values"
        result[p] = TemplateResult("/".join(_dedupe_names(out)), evidence)
    return result


def _dedupe_names(segs: list[str]) -> list[str]:
    seen: dict[str, int] = {}
    out = []
    for s in segs:
        if s in ("{id}", "{uuid}"):
            n = seen.get(s, 0) + 1
            seen[s] = n
            if n > 1:
                s = s[:-1] + str(n) + "}"
        out.append(s)
    return out
