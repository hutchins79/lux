"""Command-line utilities for Lux (master key generation, hot DB backup, password reset)."""

from __future__ import annotations

import argparse
import asyncio
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select

from lux.config import get_settings
from lux.db.models import AppSetting, User
from lux.db.session import create_engine_and_sessionmaker, hot_backup_sqlite, init_db
from lux.security.auth import hash_password
from lux.security.vault import generate_ed25519_keypair, generate_master_key


async def _reset_password(new_password: str) -> None:
    settings = get_settings()
    settings.ensure_directories()
    engine, session_factory = create_engine_and_sessionmaker(settings.database_url)
    await init_db(engine)
    async with session_factory() as session:
        hashed = hash_password(new_password)
        row = await session.get(AppSetting, "admin_password_hash")
        if row:
            row.value = hashed
        else:
            session.add(AppSetting(key="admin_password_hash", value=hashed))
        admin_user = (await session.execute(select(User).where(User.username == "admin"))).scalar_one_or_none()
        if admin_user:
            admin_user.password_hash = hashed
            admin_user.role = "admin"
            admin_user.is_active = True
            admin_user.session_version = (admin_user.session_version or 1) + 1
        else:
            session.add(
                User(
                    username="admin",
                    display_name="Administrator",
                    password_hash=hashed,
                    role="admin",
                    is_active=True,
                    session_version=1,
                )
            )
        await session.commit()
    await engine.dispose()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="lux", description="Lux Fleet Operations CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("gen-key", help="Generate a new 32-byte LUX_MASTER_KEY")
    sub.add_parser("gen-ssh-key", help="Generate an Ed25519 SSH keypair for fleet management")

    p_backup = sub.add_parser("backup", help="Create a consistent hot SQLite backup")
    p_backup.add_argument("--out", default="", help="Destination file path")

    p_pwd = sub.add_parser("reset-password", help="Set/reset the Argon2id admin password in DB")
    p_pwd.add_argument("password", help="New admin password")

    args = parser.parse_args(argv)
    if args.command == "gen-key":
        print(generate_master_key())
    elif args.command == "gen-ssh-key":
        priv, pub, fp = generate_ed25519_keypair()
        print(f"# Fingerprint: {fp}")
        print(f"# Public Key:\n{pub}\n")
        print(f"# Private Key:\n{priv}")
    elif args.command == "backup":
        settings = get_settings()
        ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        dest = Path(args.out) if args.out else settings.data_dir / f"lux-backup-{ts}.db"
        out = hot_backup_sqlite(settings.database_url, dest)
        print(f"Backup written to {out}")
    elif args.command == "reset-password":
        asyncio.run(_reset_password(args.password))
        print("Admin password updated successfully.")


if __name__ == "__main__":
    main()
