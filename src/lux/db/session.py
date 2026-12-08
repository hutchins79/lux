"""Async SQLAlchemy engine, SQLite WAL setup, and hot backup utilities."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from contextlib import closing
from pathlib import Path

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from lux.db.base import Base


def create_engine_and_sessionmaker(database_url: str) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args = {"timeout": 15}

    engine = create_async_engine(database_url, echo=False, future=True, connect_args=connect_args)

    if database_url.startswith("sqlite"):

        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.close()

    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    return engine, session_factory


async def init_db(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        yield session


def hot_backup_sqlite(database_url: str, dest_path: Path) -> Path:
    """Create a consistent point-in-time SQLite snapshot using the online backup API."""
    if not database_url.startswith("sqlite"):
        raise ValueError("Hot SQLite backup is only supported for SQLite databases.")
    raw_path = database_url.split(":///", 1)[-1].split("?", 1)[0]
    src_path = Path(raw_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(src_path))) as src, closing(sqlite3.connect(str(dest_path))) as dst:
        src.backup(dst)
    return dest_path
