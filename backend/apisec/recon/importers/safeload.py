"""Bounded, inert parsing of operator-supplied documents. Nothing here executes or fetches."""

from __future__ import annotations

import json
from typing import Any

import yaml

from apisec.domain.errors import UnsafeDocument

MAX_BYTES = 20 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 2_000_000
MAX_YAML_ALIASES = 200


def check_size(data: bytes, limit: int = MAX_BYTES) -> None:
    if len(data) > limit:
        raise UnsafeDocument(f"document is {len(data)} bytes; the limit is {limit}")


def check_structure(obj: Any, max_depth: int = MAX_DEPTH, max_nodes: int = MAX_NODES) -> None:
    """Iterative walk (no recursion) bounding nesting depth and node count."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    nodes = 0
    seen_ids: set[int] = set()
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if depth > max_depth:
            raise UnsafeDocument(f"document nesting exceeds {max_depth} levels")
        if nodes > max_nodes:
            raise UnsafeDocument(f"document has more than {max_nodes} nodes")
        if isinstance(cur, (dict, list)):
            if id(cur) in seen_ids:
                continue  # shared via YAML alias; already counted once
            seen_ids.add(id(cur))
            stack.extend((v, depth + 1) for v in (cur.values() if isinstance(cur, dict) else cur))


def load_json(data: bytes) -> Any:
    check_size(data)
    try:
        obj = json.loads(data.decode("utf-8-sig"))
    except RecursionError as exc:
        raise UnsafeDocument("JSON nesting too deep") from exc
    except (ValueError, UnicodeDecodeError) as exc:
        raise UnsafeDocument(f"invalid JSON: {exc}") from exc
    check_structure(obj)
    return obj


def load_yaml(data: bytes) -> Any:
    """safe_load only (no Python tags), with an alias budget against 'billion laughs' documents."""
    check_size(data)
    try:
        text = data.decode("utf-8-sig")
        aliases = 0
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                aliases += 1
                if aliases > MAX_YAML_ALIASES:
                    raise UnsafeDocument("YAML document uses too many aliases")
        obj = yaml.load(text, Loader=yaml.SafeLoader)  # noqa: S506 - SafeLoader
    except yaml.YAMLError as exc:
        raise UnsafeDocument(f"invalid or unsafe YAML: {str(exc)[:200]}") from exc
    except (UnicodeDecodeError, RecursionError) as exc:
        raise UnsafeDocument("undecodable or too deeply nested YAML") from exc
    check_structure(obj)
    return obj


def load_structured(data: bytes) -> Any:
    head = data.lstrip()[:1]
    return load_json(data) if head in (b"{", b"[") else load_yaml(data)
