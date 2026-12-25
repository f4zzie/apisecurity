"""Narrowing helpers for untrusted, loosely typed documents (imports, API responses)."""

from __future__ import annotations

from typing import Any


def as_dict(value: Any) -> dict[str, Any]:
    """`value` if it is a mapping, otherwise an empty one."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def clean_text(value: Any) -> str:
    """Text a database will accept: PostgreSQL refuses NUL, and lone surrogates cannot be encoded at all."""
    return ("" if value is None else str(value)).replace("\x00", "").encode("utf-8", "replace").decode()
