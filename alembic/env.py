"""Alembic environment: schema source of truth is server.db.Base.metadata.

The database URL always comes from the application config (MRM_DB_URL env var),
never hardcoded here, so migrations run against exactly what the server uses.
"""
from __future__ import annotations

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

from server.config import DB_URL  # noqa: E402
from server.db import Base  # noqa: E402

target_metadata = Base.metadata
# The same value server.db's engine was built with: migrations must land in the database the
# app actually uses. (Reading MRM_DB_URL live here would follow any process that rewrote the
# env var after import - tests do exactly that - and migrate the wrong file.)
url = DB_URL


def run_migrations_offline() -> None:
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
