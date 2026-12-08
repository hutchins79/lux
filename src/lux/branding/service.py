"""Customizable appearance, branding, and semantic Light/Dark theme service."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.config import Settings
from lux.db.models import AppSetting

HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
ALLOWED_THEMES = ("system", "light", "dark")

THEME_PRESETS: dict[str, dict[str, str]] = {
    "lux-amber": {"label": "Lux Amber", "accent": "#f59e0b", "accent_dark": "#fbbf24"},
    "slate-indigo": {"label": "Slate Indigo", "accent": "#6366f1", "accent_dark": "#818cf8"},
    "oceanic-teal": {"label": "Oceanic Teal", "accent": "#0d9488", "accent_dark": "#2dd4bf"},
    "emerald-ops": {"label": "Emerald Ops", "accent": "#10b981", "accent_dark": "#34d399"},
    "crimson-guard": {"label": "Crimson Guard", "accent": "#e11d48", "accent_dark": "#fb7185"},
    "cobalt-blue": {"label": "Cobalt Blue", "accent": "#2563eb", "accent_dark": "#60a5fa"},
}

ALLOWED_ASSET_SLOTS = ("logo_light", "logo_dark", "logo_mark", "favicon", "custom_css")
ALLOWED_IMAGE_EXTS = {".svg", ".png", ".jpg", ".jpeg", ".webp", ".ico"}


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _adjust_hex(hex_color: str, factor: float) -> str:
    r, g, b = _hex_to_rgb(hex_color)
    if factor >= 1.0:
        r = min(255, int(r + (255 - r) * (factor - 1.0)))
        g = min(255, int(g + (255 - g) * (factor - 1.0)))
        b = min(255, int(b + (255 - b) * (factor - 1.0)))
    else:
        r = max(0, int(r * factor))
        g = max(0, int(g * factor))
        b = max(0, int(b * factor))
    return f"#{r:02x}{g:02x}{b:02x}"


def _contrast_fg(hex_color: str) -> str:
    r, g, b = _hex_to_rgb(hex_color)
    # Relative luminance check (WCAG)
    luminance = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
    return "#09090b" if luminance > 0.62 else "#ffffff"


@dataclass
class BrandingConfig:
    brand_name: str = "Lux"
    tagline: str = "Asset Management"
    instance_name: str = "Primary Site"
    login_headline: str = "Sign in to Asset Console"
    footer_text: str = ""
    support_url: str = ""
    hide_powered_by: bool = False
    theme_default: str = "system"  # system | light | dark
    theme_preset: str = "lux-amber"
    accent_color: str = "#f59e0b"
    agent_service_name: str = "lux-agent"
    agent_display_name: str = "Lux Asset Agent"
    logo_light_file: str = ""
    logo_dark_file: str = ""
    logo_mark_file: str = ""
    favicon_file: str = ""
    has_custom_css: bool = False

    @property
    def accent_hover(self) -> str:
        return _adjust_hex(self.accent_color, 0.88)

    @property
    def accent_dark_mode(self) -> str:
        return _adjust_hex(self.accent_color, 1.18)

    @property
    def accent_fg(self) -> str:
        return _contrast_fg(self.accent_color)

    @property
    def accent_rgb(self) -> str:
        r, g, b = _hex_to_rgb(self.accent_color)
        return f"{r}, {g}, {b}"

    @property
    def logo_light_url(self) -> str | None:
        return f"/branding/assets/{self.logo_light_file}" if self.logo_light_file else None

    @property
    def logo_dark_url(self) -> str | None:
        return f"/branding/assets/{self.logo_dark_file}" if self.logo_dark_file else None

    @property
    def logo_mark_url(self) -> str | None:
        return f"/branding/assets/{self.logo_mark_file}" if self.logo_mark_file else None

    @property
    def favicon_url(self) -> str | None:
        return f"/branding/assets/{self.favicon_file}" if self.favicon_file else None

    @property
    def custom_css_url(self) -> str | None:
        return "/branding/assets/custom.css" if self.has_custom_css else None

    def inline_css_vars(self) -> str:
        return (
            f"--accent: {self.accent_color}; "
            f"--accent-hover: {self.accent_hover}; "
            f"--accent-dark: {self.accent_dark_mode}; "
            f"--accent-fg: {self.accent_fg}; "
            f"--accent-rgb: {self.accent_rgb};"
        )


def _find_existing_asset(branding_dir: Path, slot: str) -> str:
    if not branding_dir.exists():
        return ""
    for ext in ALLOWED_IMAGE_EXTS:
        candidate = branding_dir / f"{slot}{ext}"
        if candidate.is_file():
            return candidate.name
    return ""


def sanitize_http_url(url: str) -> str:
    """Allow only empty or http(s) URLs to prevent javascript:/data: XSS links."""
    val = (url or "").strip()
    if not val:
        return ""
    parsed = urlparse(val)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL must start with http:// or https://")
    return val


async def load_branding(session: AsyncSession, settings: Settings) -> BrandingConfig:
    rows = (
        await session.execute(select(AppSetting).where(AppSetting.key.like("branding_%")))
    ).scalars().all()
    kv = {r.key: r.value for r in rows}

    accent = kv.get("branding_accent_color") or settings.accent_color
    if not HEX_COLOR_RE.match(accent):
        accent = "#f59e0b"

    theme_default = kv.get("branding_theme_default") or settings.theme_default
    if theme_default not in ALLOWED_THEMES:
        theme_default = "system"

    brand_name = (kv.get("branding_name") or settings.brand_name or "Lux").strip()
    bdir = settings.branding_dir

    raw_support = (kv.get("branding_support_url") or "").strip()
    try:
        safe_support = sanitize_http_url(raw_support)
    except ValueError:
        safe_support = ""

    return BrandingConfig(
        brand_name=brand_name,
        tagline=(kv.get("branding_tagline") or settings.brand_tagline or "Asset Management").strip(),
        instance_name=(kv.get("branding_instance_name") or settings.instance_name or "Primary Site").strip(),
        login_headline=(kv.get("branding_login_headline") or f"Sign in to {brand_name}").strip(),
        footer_text=(kv.get("branding_footer_text") or "").strip(),
        support_url=safe_support,
        hide_powered_by=kv.get("branding_hide_powered_by", "false").lower() == "true",
        theme_default=theme_default,
        theme_preset=kv.get("branding_theme_preset") or "lux-amber",
        accent_color=accent,
        agent_service_name=(kv.get("branding_agent_service_name") or "lux-agent").strip(),
        agent_display_name=(kv.get("branding_agent_display_name") or f"{brand_name} Asset Agent").strip(),
        logo_light_file=_find_existing_asset(bdir, "logo_light"),
        logo_dark_file=_find_existing_asset(bdir, "logo_dark"),
        logo_mark_file=_find_existing_asset(bdir, "logo_mark"),
        favicon_file=_find_existing_asset(bdir, "favicon"),
        has_custom_css=(bdir / "custom.css").is_file(),
    )


async def save_branding_settings(session: AsyncSession, updates: dict[str, str]) -> None:
    for key, value in updates.items():
        if not key.startswith("branding_"):
            continue
        existing = await session.get(AppSetting, key)
        if existing:
            existing.value = value
        else:
            session.add(AppSetting(key=key, value=value))
    await session.commit()


def save_branding_asset(branding_dir: Path, slot: str, filename: str, content: bytes) -> str:
    if slot not in ALLOWED_ASSET_SLOTS:
        raise ValueError(f"Unsupported branding asset slot: {slot}")
    branding_dir.mkdir(parents=True, exist_ok=True)

    if slot == "custom_css":
        if len(content) > 256 * 1024:
            raise ValueError("Custom CSS must be 256 KB or smaller.")
        dest = branding_dir / "custom.css"
        dest.write_bytes(content)
        return dest.name

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTS:
        raise ValueError(f"Unsupported image extension '{ext}'. Allowed: {sorted(ALLOWED_IMAGE_EXTS)}")
    if len(content) > 2 * 1024 * 1024:
        raise ValueError("Logo/favicon asset must be 2 MB or smaller.")

    # Basic SVG script neutralization check
    if ext == ".svg":
        text = content.decode("utf-8", errors="ignore").lower()
        if "<script" in text or "javascript:" in text or "onerror=" in text or "onload=" in text:
            raise ValueError("SVG contains disallowed script or event handler attributes.")

    # Remove older extensions for this slot
    for old_ext in ALLOWED_IMAGE_EXTS:
        old = branding_dir / f"{slot}{old_ext}"
        if old.exists():
            old.unlink()

    dest = branding_dir / f"{slot}{ext}"
    dest.write_bytes(content)
    return dest.name
