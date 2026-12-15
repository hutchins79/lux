"""Async SQLAlchemy engine, SQLite WAL setup, and hot backup utilities."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from contextlib import closing
from pathlib import Path

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from lux.db.base import Base

# Additive column migrations for upgrading existing SQLite databases in-place without data loss.
_ADDITIVE_COLUMNS: list[tuple[str, str, str]] = [
    ("hosts", "manufacturer", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "model", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "serial_number", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "bios_version", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "mac_address", "VARCHAR(64) DEFAULT ''"),
    ("hosts", "ip_addresses", "JSON DEFAULT '[]'"),
    ("hosts", "last_logged_in_user", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "asset_tag", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "owner", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "location", "VARCHAR(128) DEFAULT ''"),
    ("hosts", "purchase_date", "VARCHAR(32) DEFAULT ''"),
    ("hosts", "warranty_expires", "VARCHAR(32) DEFAULT ''"),
    ("hosts", "maintenance_mode", "BOOLEAN DEFAULT 0"),
    ("hosts", "offline_strikes", "INTEGER DEFAULT 0"),
    ("hosts", "last_disk_alert_at", "DATETIME"),
    ("inventory_snapshots", "security_info", "JSON DEFAULT '{}'"),
    ("inventory_snapshots", "software_digest", "JSON DEFAULT '[]'"),
    ("alert_channels", "quiet_hours_start", "VARCHAR(8) DEFAULT ''"),
    ("alert_channels", "quiet_hours_end", "VARCHAR(8) DEFAULT ''"),
    ("alert_channels", "quiet_hours_tz", "VARCHAR(64) DEFAULT 'UTC'"),
    ("users", "session_version", "INTEGER DEFAULT 1"),
    ("hosts", "server_type", "VARCHAR(32) DEFAULT 'server'"),
    ("agent_enrollments", "encrypted_token", "BLOB"),
    ("networks", "jump_host_key", "TEXT"),
]


def _run_additive_migrations(sync_conn) -> None:
    if sync_conn.dialect.name != "sqlite":
        return
    table_cols: dict[str, set[str]] = {}
    for table, col, col_def in _ADDITIVE_COLUMNS:
        if table not in table_cols:
            rows = sync_conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
            table_cols[table] = {r[1] for r in rows}
        if table_cols[table] and col not in table_cols[table]:
            sync_conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"))
            table_cols[table].add(col)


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
        await conn.run_sync(_run_additive_migrations)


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
