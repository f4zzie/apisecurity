from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from apisec.config.settings import get_settings
from apisec.infrastructure.db.base import Base

_engine: Engine | None = None
_factory: sessionmaker[Session] | None = None


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        kwargs: dict = {"connect_args": {"check_same_thread": False}}
        if ":memory:" in url or url == "sqlite://":
            kwargs["poolclass"] = StaticPool
        else:
            Path(url.split("///", 1)[1]).parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(url, **kwargs)

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _record):  # type: ignore[no-untyped-def]
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=10000")
            cur.close()

        return engine
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    return create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10)


def configure(url: str | None = None, engine: Engine | None = None) -> Engine:
    """(Re)bind the process-wide engine. Tests call this with their own database."""
    global _engine, _factory
    _engine = engine or make_engine(url or get_settings().database_url)
    _factory = sessionmaker(_engine, expire_on_commit=False)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        configure()
    assert _engine is not None
    return _engine


def create_all() -> None:
    """Create tables directly. Used for SQLite (CLI/dev/tests); PostgreSQL uses Alembic."""
    import apisec.infrastructure.db.models  # noqa: F401

    Base.metadata.create_all(get_engine())


def must_get[T](s: Session, model: type[T], ident: Any) -> T:
    """`Session.get` for a row that has to exist (a scan the worker was handed, a scan's project)."""
    row = s.get(model, ident) if ident is not None else None
    if row is None:
        from apisec.domain.errors import NotFound

        raise NotFound(f"{model.__name__} not found")
    return row


@contextmanager
def session_scope() -> Iterator[Session]:
    if _factory is None:
        configure()
    assert _factory is not None
    session = _factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()
