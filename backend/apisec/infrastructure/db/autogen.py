"""Autogenerate policy shared by `env.py` and the PostgreSQL migration test.

PostgreSQL full-text search is implemented as an expression index
(`to_tsvector('simple', search_text)`), which Alembic cannot express against the
SQLAlchemy model metadata. It is created explicitly in revision 0002, so both
`alembic revision --autogenerate` and `compare_metadata` must ignore it or they
would propose dropping it on every run. Every other object is compared normally.
"""

from __future__ import annotations

from typing import Any

FTS_INDEX = "ix_vulnerability_knowledge_fts"


def include_object(obj: Any, name: str | None, type_: str, reflected: bool, compare_to: Any) -> bool:
    return not (type_ == "index" and name == FTS_INDEX)
