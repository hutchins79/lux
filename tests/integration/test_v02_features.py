"""Comprehensive v0.2.0 unit & E2E integration tests covering enhancements #18-#31."""

from __future__ import annotations

import re
import sqlite3
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from lux import __version__
from lux.branding.service import BrandingConfig
from lux.collectors.diff import compute_host_change_history
from lux.collectors.ingest import ingest_host_inventory
from lux.config import Settings
from lux.db.models import AlertChannel, Host, InventorySnapshot
from lux.db.session import create_engine_and_sessionmaker, init_db
from lux.main import create_app
from lux.notifications.dispatcher import (
    ALERT_CHANNEL_KINDS,
    build_fleet_digest_report,
    is_in_quiet_hours,
    summarize_channel_target,
)
from lux.security.vault import generate_master_key
from lux.transport.wol import build_magic_packet, normalize_mac


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


@asynccontextmanager
async def _make_client(tmp_path: Path):
    cfg = Settings(
        data_dir=tmp_path / "data",
        vault_dir=tmp_path / "data" / "vault",
        branding_dir=tmp_path / "data" / "branding",
        downloads_dir=tmp_path / "downloads",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'lux.db').as_posix()}",
        master_key=generate_master_key(),
        admin_password="TestPassword123!",
        scheduler_enabled=False,
        public_url="http://testserver",
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            yield client, app


async def _login(client: httpx.AsyncClient, username: str = "admin", password: str = "TestPassword123!") -> None:
    r = await client.post("/login", data={"username": username, "password": password})
    assert r.status_code == 303
    assert r.headers["location"] == "/"


@pytest.mark.asyncio
async def test_additive_sqlite_migration_upgrades_v01_db(tmp_path: Path) -> None:
    """Verify init_db() safely adds v0.2.0 columns onto an existing v0.1.0 SQLite database."""
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE hosts (id VARCHAR(32) PRIMARY KEY, hostname VARCHAR(255), address VARCHAR(255))")
    conn.execute("CREATE TABLE inventory_snapshots (id INTEGER PRIMARY KEY, host_id VARCHAR(32))")
    conn.execute("CREATE TABLE alert_channels (id VARCHAR(32) PRIMARY KEY, name VARCHAR(128))")
    conn.execute("INSERT INTO hosts (id, hostname, address) VALUES ('h1', 'legacy-box', '192.0.2.50')")
    conn.commit()
    conn.close()

    engine, _ = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await init_db(engine)
    await engine.dispose()

    conn = sqlite3.connect(str(db_file))
    host_cols = {r[1] for r in conn.execute("PRAGMA table_info(hosts)").fetchall()}
    snap_cols = {r[1] for r in conn.execute("PRAGMA table_info(inventory_snapshots)").fetchall()}
    alert_cols = {r[1] for r in conn.execute("PRAGMA table_info(alert_channels)").fetchall()}
    row = conn.execute("SELECT hostname FROM hosts WHERE id='h1'").fetchone()
    conn.close()

    assert {"manufacturer", "serial_number", "warranty_expires", "maintenance_mode", "offline_strikes"}.issubset(host_cols)
    assert {"security_info", "software_digest"}.issubset(snap_cols)
    assert {"quiet_hours_start", "quiet_hours_end", "quiet_hours_tz"}.issubset(alert_cols)
    assert row == ("legacy-box",)


def test_wol_magic_packet_and_quiet_hours_and_drift_engine() -> None:
    # #29 Wake-on-LAN
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    pkt = build_magic_packet("aa:bb:cc:dd:ee:ff")
    assert len(pkt) == 102
    assert pkt[:6] == b"\xff" * 6
    with pytest.raises(ValueError):
        normalize_mac("not-a-mac")

    # #30 Quiet hours (normal window + midnight wraparound)
    ch_wrap = AlertChannel(name="night", kind="discord", quiet_hours_start="22:00", quiet_hours_end="07:00", quiet_hours_tz="UTC")
    assert is_in_quiet_hours(ch_wrap, datetime(2026, 6, 1, 23, 30, tzinfo=UTC)) is True
    assert is_in_quiet_hours(ch_wrap, datetime(2026, 6, 1, 3, 15, tzinfo=UTC)) is True
    assert is_in_quiet_hours(ch_wrap, datetime(2026, 6, 1, 14, 0, tzinfo=UTC)) is False
    assert {"discord", "slack", "ntfy", "pushover", "teams"}.issubset(ALERT_CHANNEL_KINDS.keys())
    assert "ntfy.sh/ops" in summarize_channel_target(
        AlertChannel(name="n", kind="ntfy", config={"ntfy_server": "https://ntfy.sh", "ntfy_topic": "ops"})
    )

    # #25 Change & Drift History
    t0 = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    s1 = InventorySnapshot(
        host_id="h1",
        collected_at=t0,
        os_info={"build": "26100.1000"},
        hardware_info={"ram_total_mb": 16384, "ip_addresses": ["192.0.2.10"]},
        pending_updates=[{"id": "KB1"}],
        software_digest=[{"name": "AppA", "version": "1.0"}, {"name": "OldApp", "version": "2.0"}],
    )
    s2 = InventorySnapshot(
        host_id="h1",
        collected_at=t0 + timedelta(hours=1),
        os_info={"build": "26100.2000"},
        hardware_info={"ram_total_mb": 32768, "ip_addresses": ["192.0.2.11"]},
        pending_updates=[],
        software_digest=[{"name": "AppA", "version": "1.1"}, {"name": "NewApp", "version": "3.0"}],
    )
    timeline = compute_host_change_history([s2, s1])
    assert len(timeline) == 1
    cats = {c["category"] for c in timeline[0]["changes"]}
    assert {"os", "hardware", "network", "updates", "sw_added", "sw_upgraded", "sw_removed"}.issubset(cats)


@pytest.mark.asyncio
async def test_starter_templates_dry_run_edit_and_bulk_actions(tmp_path: Path) -> None:
    """Covers #18 (bulk/tags/sort/export), #21 (edit templates/schedules/chains), #22 (starter templates + dry run)."""
    async with _make_client(tmp_path) as (client, app):
        await _login(client)

        # #22 Starter templates seeded automatically
        jobs_page = await client.get("/jobs")
        assert jobs_page.status_code == 200
        assert "Fleet Inventory Scan" in jobs_page.text
        assert "Windows Updates + USO Refresh" in jobs_page.text
        csrf = _extract_csrf(jobs_page.text)

        # Add two hosts
        for name, ip, osf in [("srv-alpha", "192.0.2.10", "linux"), ("ws-beta", "192.0.2.11", "windows")]:
            r = await client.post(
                "/hosts/add",
                data={"csrf_token": csrf, "hostname": name, "address": ip, "os_family": osf},
            )
            assert r.status_code == 303

        rt = app.state.runtime
        async with rt.session_factory() as session:
            from sqlalchemy import select

            from lux.db.models import JobTemplate

            hosts = (await session.execute(select(Host).order_by(Host.hostname))).scalars().all()
            tpl = (await session.execute(select(JobTemplate).where(JobTemplate.name == "Fleet Inventory Scan"))).scalar_one()
            host_ids = [h.id for h in hosts]
            tpl_id = tpl.id

        # #18 Bulk add tag + maintenance mode + CSV/JSON export
        r_bulk = await client.post(
            "/hosts/bulk",
            data={"csrf_token": csrf, "action": "add_tag", "tag_value": "prod", "host_ids": host_ids},
        )
        assert r_bulk.status_code == 303
        assets = await client.get("/assets?tag=prod&sort=hostname&order=desc")
        assert assets.status_code == 200
        assert "srv-alpha" in assets.text and "ws-beta" in assets.text

        csv_r = await client.get("/hosts/export.csv")
        assert csv_r.status_code == 200 and "srv-alpha" in csv_r.text and "Serial Number" in csv_r.text
        json_r = await client.get("/hosts/export.json")
        assert json_r.status_code == 200 and len(json_r.json()) == 2

        # #22 Pre-flight Dry-Run preview
        prev = await client.post(f"/jobs/templates/{tpl_id}/preview", data={"csrf_token": csrf})
        assert prev.status_code == 200
        pdata = prev.json()
        assert pdata["total"] == 2
        assert {t["hostname"] for t in pdata["targets"]} == {"srv-alpha", "ws-beta"}

        # #21 Edit Job Template
        edit_r = await client.post(
            f"/jobs/templates/{tpl_id}/edit",
            data={
                "csrf_token": csrf,
                "name": "Fleet Inventory Scan Updated",
                "job_type": "inventory",
                "os_filter": "any",
                "rollout_strategy": "serial",
                "max_concurrency": "2",
            },
        )
        assert edit_r.status_code == 303
        assert "Fleet Inventory Scan Updated" in (await client.get("/jobs")).text


@pytest.mark.asyncio
async def test_hardware_security_drift_probes_alerts_palette_and_rbac(tmp_path: Path) -> None:
    """Covers #20, #23, #24, #25, #26, #28, #30, #31 end-to-end."""
    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        rt = app.state.runtime

        # Create host and ingest two snapshots with hardware + security + software diff
        dash = await client.get("/")
        csrf = _extract_csrf(dash.text)
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "fin-01", "address": "192.0.2.25", "os_family": "windows"},
        )
        async with rt.session_factory() as session:
            from sqlalchemy import select

            host = (await session.execute(select(Host).where(Host.hostname == "fin-01"))).scalar_one()
            host_id = host.id
            await ingest_host_inventory(
                session,
                host,
                {
                    "os_family": "windows",
                    "os_version_summary": "Windows 11 Pro 24H2",
                    "os_info": {"build": "26100.100"},
                    "hardware_info": {
                        "manufacturer": "Dell Inc.",
                        "model": "OptiPlex 7010",
                        "serial_number": "SN-TEST-99",
                        "bios_version": "1.14.0",
                        "mac_address": "AA:BB:CC:DD:EE:01",
                        "ip_addresses": ["192.0.2.25"],
                        "last_logged_in_user": "CONTOSO\\jdoe",
                        "cpu_cores": 8,
                        "ram_total_mb": 16384,
                        "disks": [{"mount": "C:", "total_gb": 500, "free_gb": 100, "used_pct": 80}],
                    },
                    "security_info": {
                        "disk_encryption": "C:: On (100%)",
                        "antivirus": {"product": "Windows Defender", "enabled": True, "sig_age_days": 0},
                        "firewall": "Domain:On, Private:On",
                        "local_admins": ["BUILTIN\\Administrator"],
                        "listening_ports": [22, 445],
                        "services": [{"name": "sshd", "status": "Running"}],
                    },
                    "pending_updates": [{"id": "KB5001", "title": "CU"}],
                    "installed_software": [{"name": "7-Zip", "version": "23.01"}],
                },
            )
            await ingest_host_inventory(
                session,
                host,
                {
                    "os_family": "windows",
                    "os_version_summary": "Windows 11 Pro 25H2",
                    "os_info": {"build": "26200.50"},
                    "hardware_info": {
                        "ram_total_mb": 16384,
                        "disks": [{"mount": "C:", "total_gb": 500, "free_gb": 50, "used_pct": 90}],
                    },
                    "pending_updates": [],
                    "installed_software": [{"name": "7-Zip", "version": "24.09"}, {"name": "Git", "version": "2.47"}],
                },
            )

        # #23 Edit lifecycle metadata & verify Host Detail renders hardware, security, drift & disk chart
        r_ed = await client.post(
            f"/hosts/{host_id}/edit",
            data={
                "csrf_token": csrf,
                "address": "192.0.2.25",
                "ssh_port": "22",
                "os_family": "windows",
                "transport_mode": "ssh",
                "asset_tag": "AT-9001",
                "owner": "Finance Team",
                "location": "HQ Floor 2",
                "warranty_expires": "2026-12-31",
                "maintenance_mode": "1",
            },
        )
        assert r_ed.status_code == 303
        detail = await client.get(f"/hosts/{host_id}")
        assert detail.status_code == 200
        for expected in ("Dell Inc.", "SN-TEST-99", "AT-9001", "Finance Team", "Maintenance Mode", "C:: On (100%)", "26200.50", "Git"):
            assert expected in detail.text

        # #26 Custom Fact Probe CRUD
        r_probe = await client.post(
            "/settings/probes/save",
            data={
                "csrf_token": csrf,
                "name": "Custom App Check",
                "slug": "customapp",
                "os_family": "windows",
                "script": 'Write-Output \'{"summary_badge":"App OK","status":"ok"}\'',
                "is_enabled": "1",
            },
        )
        assert r_probe.status_code == 303
        assert "Custom App Check" in (await client.get("/settings?tab=probes")).text

        # #20 Spoke outbound relay settings save
        r_spoke = await client.post(
            "/settings/spoke/save",
            data={
                "csrf_token": csrf,
                "spoke_enabled": "1",
                "hub_url": "https://hub.example.invalid",
                "spoke_token": "lux_fed_demo_token",
                "verify_tls": "1",
            },
        )
        assert r_spoke.status_code == 303
        assert "https://hub.example.invalid" in (await client.get("/settings?tab=instances")).text

        # #30 Alert provider (Discord + quiet hours) & Fleet Digest builder
        r_al = await client.post(
            "/settings/alerts/save",
            data={
                "csrf_token": csrf,
                "name": "Ops Discord",
                "kind": "discord",
                "is_enabled": "1",
                "webhook_url": "https://discord.com/api/webhooks/1/fake",
                "quiet_hours_start": "22:00",
                "quiet_hours_end": "07:00",
                "quiet_hours_tz": "UTC",
                "events": ["job_failed", "fleet_digest"],
            },
        )
        assert r_al.status_code == 303
        assert "Ops Discord" in (await client.get("/settings?tab=alerts")).text

        async with rt.session_factory() as session:
            title, body = await build_fleet_digest_report(session, BrandingConfig())
            assert "Fleet Health Digest" in title
            assert "Disk Warnings (>=85%): 1" in body

        # #28 Agent /version endpoint with bundled binary SHA-256
        dl_dir = rt.settings.downloads_dir
        dl_dir.mkdir(parents=True, exist_ok=True)
        (dl_dir / "lux-agent-linux-amd64").write_bytes(b"fake-elf-binary")
        r_enr_tok = await client.post("/agents/enrollments/create", data={"csrf_token": csrf, "label": "v02-test"})
        assert r_enr_tok.status_code == 303
        rev_key = r_enr_tok.headers["location"].split("reveal=")[1].split("&")[0]
        enr_tok = rt.one_time_secrets.pop(rev_key)["token"]
        enr_resp = await client.post(
            "/api/v1/agent/enroll",
            json={"enrollment_token": enr_tok, "hostname": "agt-01", "os_family": "linux"},
        )
        assert enr_resp.status_code == 200
        agt_token = enr_resp.json()["agent_token"]
        ver_resp = await client.get(
            "/api/v1/agent/version?os_name=linux&arch=amd64",
            headers={"Authorization": f"Bearer {agt_token}"},
        )
        assert ver_resp.status_code == 200
        vdata = ver_resp.json()
        assert vdata["version"] == __version__
        assert vdata["available"] is True and len(vdata["sha256"]) == 64

        # #31 Command Palette search
        pal = await client.get("/search/palette?q=fin-01")
        assert pal.status_code == 200
        assert any(i["title"] == "fin-01" for i in pal.json()["items"])

        # #31 Multi-User RBAC: create viewer + operator and verify permission boundaries
        r_u1 = await client.post(
            "/settings/users/create",
            data={"csrf_token": csrf, "username": "readonly", "display_name": "Viewer", "role": "viewer", "password": "ViewerPass123!"},
        )
        assert r_u1.status_code == 303
        r_u2 = await client.post(
            "/settings/users/create",
            data={"csrf_token": csrf, "username": "opsuser", "display_name": "Operator", "role": "operator", "password": "OperPass123!"},
        )
        assert r_u2.status_code == 303

        # Sign in as Viewer -> can read dashboard & CSV, gets 403 on host add and settings mutation
        await client.post("/logout", data={"csrf_token": csrf})
        await _login(client, username="readonly", password="ViewerPass123!")
        v_dash = await client.get("/")
        assert v_dash.status_code == 200
        v_csrf = _extract_csrf(v_dash.text)
        assert (await client.get("/hosts/export.csv")).status_code == 200
        assert (
            await client.post(
                "/hosts/add",
                data={"csrf_token": v_csrf, "hostname": "blocked", "address": "192.0.2.99", "os_family": "linux"},
            )
        ).status_code == 403

        # Sign in as Operator -> can add host, gets 403 on admin-only settings/users/create
        await client.post("/logout", data={"csrf_token": v_csrf})
        await _login(client, username="opsuser", password="OperPass123!")
        o_dash = await client.get("/")
        o_csrf = _extract_csrf(o_dash.text)
        assert (
            await client.post(
                "/hosts/add",
                data={"csrf_token": o_csrf, "hostname": "ops-added", "address": "192.0.2.88", "os_family": "linux"},
            )
        ).status_code == 303
        assert (
            await client.post(
                "/settings/users/create",
                data={"csrf_token": o_csrf, "username": "sneaky", "role": "admin", "password": "SneakyPass123!"},
            )
        ).status_code == 403


@pytest.mark.asyncio
async def test_responsive_display_switcher_and_decluttered_workspaces(tmp_path: Path) -> None:
    """Covers #32-#34: Display View switcher under Sign out, mobile drawer/bottom nav, and tabbed workspaces."""
    async with _make_client(tmp_path) as (client, _app):
        await _login(client)

        dash = await client.get("/")
        assert dash.status_code == 200
        # Compact Sun/Moon & Desktop/Mobile icon bar lives directly under Sign out (no Tablet mode)
        signout_idx = dash.text.find("Sign out (")
        bar_idx = dash.text.find("footer-icon-bar")
        assert signout_idx != -1 and bar_idx > signout_idx
        assert 'data-set-display="desktop"' in dash.text
        assert 'data-set-display="mobile"' in dash.text
        assert 'data-set-display="tablet"' not in dash.text
        assert 'data-set-theme="light"' in dash.text and 'data-set-theme="dark"' in dash.text
        assert "mobile-bottom-nav" in dash.text
        assert "luxOpenDrawer()" in dash.text
        assert "luxToggleAllAssetRows" in (await client.get("/static/lux.js")).text
        assert "mobile-collapsible" in (await client.get("/static/lux.css")).text

        # Grouped Settings navigation & dedicated Users tab
        settings_pg = await client.get("/settings?tab=users")
        assert settings_pg.status_code == 200
        assert "settings-nav-heading" in settings_pg.text and "Users &amp; Role-Based Access Control" in settings_pg.text

        # Decluttered tabbed pages & modals
        jobs = await client.get("/jobs")
        assert jobs.status_code == 200
        assert 'id="new-tpl-modal"' in jobs.text and 'data-tab-target="jobs-vault"' in jobs.text

        nets = await client.get("/networks")
        assert nets.status_code == 200
        assert "Networks &amp; Discovery" in nets.text and 'data-tab-target="net-proxmox"' not in nets.text
        creds_ag = await client.get("/settings?tab=credentials")
        assert creds_ag.status_code == 200 and 'id="compiled-agents"' in creds_ag.text

        scheds = await client.get("/schedules")
        assert scheds.status_code == 200
        assert 'id="new-sched-modal"' in scheds.text
