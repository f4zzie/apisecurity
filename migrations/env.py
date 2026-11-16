from __future__ import annotations

from alembic import context

import apisec.infrastructure.db.models  # noqa: F401 - registers every table on Base.metadata
from apisec.config.settings import get_settings
from apisec.infrastructure.db.autogen import include_object
from apisec.infrastructure.db.base import Base
from apisec.infrastructure.db.session import make_engine

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(url=get_settings().database_url, target_metadata=target_metadata, literal_binds=True,
                      compare_type=True, include_object=include_object)  # fmt: skip
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = context.config.attributes.get("engine") or make_engine(get_settings().database_url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True,
                          include_object=include_object,
                          render_as_batch=connection.dialect.name == "sqlite")  # fmt: skip
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
