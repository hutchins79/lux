"""Application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="LUX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Security & Auth
    master_key: str = Field(
        default="",
        description="32-byte URL-safe base64 key for AES-256-GCM vault encryption.",
    )
    admin_password: str = Field(
        default="",
        description="Initial admin password (Argon2id-hashed into app_settings on first boot).",
    )
    session_secret: str = Field(
        default="",
        description="Optional secret for signing cookies (derived from master_key if unset).",
    )
    trusted_auth_header: str = Field(
        default="",
        description="Optional reverse-proxy SSO header (e.g. Remote-User, Tailscale-User-Login).",
    )

    # Storage & Database
    database_url: str = Field(default="sqlite+aiosqlite:///./data/lux.db")
    data_dir: Path = Field(default=Path("./data"))
    vault_dir: Path = Field(default=Path("./data/vault"))
    branding_dir: Path = Field(default=Path("./data/branding"))
    downloads_dir: Path = Field(default=Path("./downloads"))

    # Instance Identity & Network
    public_url: str = Field(default="http://localhost:8080")
    instance_name: str = Field(default="Primary Site")
    default_timezone: str = Field(default="UTC")

    # Background Tasks & Retention
    scheduler_enabled: bool = Field(default=True)
    retention_days: int = Field(default=90, ge=1, le=3650)

    # Customizable Appearance Boot Defaults (overridable live in Settings -> Appearance)
    brand_name: str = Field(default="Lux")
    brand_tagline: str = Field(default="Asset Management")
    theme_default: str = Field(default="system")
    accent_color: str = Field(default="#f59e0b")

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.branding_dir.mkdir(parents=True, exist_ok=True)
        self.downloads_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
