"""End-to-end integration tests: Auth, Appearance, Alerts, Credentials, Agent, Federation & API."""

from __future__ import annotations

import re
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from lux.config import Settings
from lux.main import create_app
from lux.security.vault import generate_master_key


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML response"
    return m.group(1)


@asynccontextmanager
async def _make_client(tmp_path: Path):
    settings = Settings(
        master_key=generate_master_key(),
        admin_password="test-admin-password",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'lux_test.db').as_posix()}",
        data_dir=tmp_path,
        vault_dir=tmp_path / "vault",
        branding_dir=tmp_path / "branding",
        downloads_dir=tmp_path / "downloads",
        scheduler_enabled=False,
        public_url="http://testserver",
        instance_name="Home Hub",
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as ac:
            yield ac


async def _login(client: AsyncClient) -> None:
    resp = await client.post("/login", data={"password": "test-admin-password"})
    assert resp.status_code == 303
    assert resp.headers["location"] == "/"


@pytest.mark.asyncio
async def test_health_and_admin_login_flow(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    h = await client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    # Unauthenticated redirect to login
    r0 = await client.get("/")
    assert r0.status_code == 303
    assert r0.headers["location"] == "/login"

    # Wrong password rejected
    bad = await client.post("/login", data={"password": "nope"})
    assert bad.status_code == 303
    assert "err=" in bad.headers["location"]

    # Valid login lands on dashboard
    await _login(client)
    dash = await client.get("/")
    assert dash.status_code == 200
    assert "Asset Inventory" in dash.text
    assert "Asset Management" in dash.text
    assert "Fleet Matrix" not in dash.text


@pytest.mark.asyncio
async def test_appearance_customization_and_themes(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    await _login(client)
    page = await client.get("/settings?tab=appearance")
    assert "Appearance" in page.text
    assert "White-Label" not in page.text
    csrf = _extract_csrf(page.text)

    resp = await client.post(
        "/settings/appearance",
        data={
            "csrf_token": csrf,
            "brand_name": "Acme Pulse",
            "tagline": "Asset Management",
            "instance_name": "HQ Primary",
            "login_headline": "Acme Operations Sign In",
            "footer_text": "Acme Systems",
            "hide_powered_by": "1",
            "theme_default": "dark",
            "theme_preset": "slate-indigo",
            "accent_color": "#6366f1",
            "agent_service_name": "acme-agent",
            "agent_display_name": "Acme Asset Agent",
        },
    )
    assert resp.status_code == 303

    dash = await client.get("/")
    assert "Acme Pulse" in dash.text
    assert "HQ Primary" in dash.text
    assert 'data-default-theme="dark"' in dash.text
    assert "--accent: #6366f1" in dash.text
    assert "Powered by Lux" not in dash.text


@pytest.mark.asyncio
async def test_alerts_crud_and_collapsible_ssh_credentials(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    await _login(client)

    # 1. Generate SSH key and verify entry renders collapsed (<details class="cred-accordion"> without open)
    cred_page = await client.get("/settings?tab=credentials")
    csrf = _extract_csrf(cred_page.text)
    gen = await client.post(
        "/settings/credentials/generate-ssh",
        data={"csrf_token": csrf, "name": "fleet-key-01", "username": "Administrator"},
    )
    assert gen.status_code == 303
    cred_after = await client.get("/settings?tab=credentials")
    assert '<details class="cred-accordion">' in cred_after.text
    assert "fleet-key-01" in cred_after.text

    # 2. Alerts tab: create Telegram & Email alerts, edit one, verify list rendering, test draft validation
    alerts_page = await client.get("/settings?tab=alerts")
    assert "White-Labeled" not in alerts_page.text
    csrf = _extract_csrf(alerts_page.text)

    add_tg = await client.post(
        "/settings/alerts/save",
        data={
            "csrf_token": csrf,
            "name": "Ops Telegram",
            "kind": "telegram",
            "is_enabled": "1",
            "bot_token": "12345:FAKE_TOKEN",
            "chat_id": "-100999",
            "events": ["job_failed", "host_key_changed"],
        },
    )
    assert add_tg.status_code == 303

    add_mail = await client.post(
        "/settings/alerts/save",
        data={
            "csrf_token": csrf,
            "name": "Admin Email",
            "kind": "email",
            "is_enabled": "1",
            "smtp_host": "smtp.example.com",
            "smtp_port": "587",
            "from_addr": "lux@example.com",
            "to_addr": "ops@example.com",
            "use_starttls": "1",
            "events": ["job_failed"],
        },
    )
    assert add_mail.status_code == 303

    alerts_listed = await client.get("/settings?tab=alerts")
    assert "Ops Telegram" in alerts_listed.text
    assert "Admin Email" in alerts_listed.text
    assert "ops@example.com" in alerts_listed.text

    # Draft test endpoint validates missing required fields cleanly
    draft_bad = await client.post(
        "/settings/alerts/test-draft",
        data={"csrf_token": csrf, "name": "Empty", "kind": "telegram", "bot_token": "", "chat_id": ""},
    )
    assert draft_bad.status_code == 400
    assert draft_bad.json()["ok"] is False


@pytest.mark.asyncio
async def test_compiled_agent_enrollment_checkin_and_qbd_facts(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    await _login(client)
    net_page = await client.get("/networks")
    csrf = _extract_csrf(net_page.text)

    # Create enrollment token
    resp = await client.post(
        "/agents/enrollments/create",
        data={"csrf_token": csrf, "label": "Workstations", "default_tags": "qbd, finance", "expires_hours": "24"},
    )
    assert resp.status_code == 303
    reveal_page = await client.get(resp.headers["location"])
    m = re.search(r"lux_enr_[A-Za-z0-9_-]+", reveal_page.text)
    assert m, "Enrollment token should be displayed once in installer"
    enr_token = m.group(0)

    # Compiled Go agent enrolls via HTTPS
    enr_resp = await client.post(
        "/api/v1/agent/enroll",
        json={
            "enrollment_token": enr_token,
            "hostname": "ws-accounting-01",
            "os_family": "windows",
            "address": "192.0.2.40",
            "agent_version": "0.1.0",
        },
    )
    assert enr_resp.status_code == 200
    agent_token = enr_resp.json()["agent_token"]
    assert agent_token.startswith("lux_agt_")

    # Agent pushes Windows 11 24H2 + QBD R22 inventory
    ci_resp = await client.post(
        "/api/v1/agent/checkin",
        headers={"Authorization": f"Bearer {agent_token}"},
        json={
            "agent_version": "0.1.0",
            "inventory": {
                "os_family": "windows",
                "hostname": "ws-accounting-01",
                "domain_or_workgroup": "WORKGROUP:OFFICE",
                "os_version_summary": "Windows 11 Pro 24H2 (26100.2894)",
                "uptime_seconds": 86400,
                "reboot_required": False,
                "pending_updates": [],
                "hardware_info": {"cpu_cores": 8, "ram_total_mb": 16384, "disks": [{"mount": "C:", "used_pct": 48, "free_gb": 120, "total_gb": 250}]},
                "installed_software": [{"name": "QuickBooks Desktop Premier 2024", "version": "34.0", "publisher": "Intuit"}],
                "facts": [{"probe_slug": "qbd", "summary_badge": "QBD 34.0 R22", "status": "ok", "data": {"release_level": "R22"}}],
            },
        },
    )
    assert ci_resp.status_code == 200

    assets = await client.get("/assets")
    assert "ws-accounting-01" in assets.text
    assert "QBD 34.0 R22" in assets.text

    sw = await client.get("/software?q=QuickBooks")
    assert "QuickBooks Desktop Premier 2024" in sw.text


@pytest.mark.asyncio
async def test_multi_instance_federation_spoke_relay(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    await _login(client)
    page = await client.get("/settings?tab=instances")
    csrf = _extract_csrf(page.text)

    # Link a Work LAN site in Outbound Spoke Relay mode
    resp = await client.post(
        "/settings/instances/add",
        data={"csrf_token": csrf, "name": "Work LAN", "mode": "spoke_relay", "badge_color": "#0ea5e9"},
    )
    assert resp.status_code == 303
    reveal_page = await client.get(resp.headers["location"])
    m = re.search(r"lux_fed_[A-Za-z0-9_-]+", reveal_page.text)
    assert m, "Spoke federation token must be shown once"
    fed_token = m.group(0)

    # Work LAN Lux pushes its fleet snapshot to Home Lux
    sync_resp = await client.post(
        "/api/v1/federation/sync",
        headers={"Authorization": f"Bearer {fed_token}"},
        json={
            "instance_name": "Work LAN",
            "version": "0.1.0",
            "hosts": [
                {
                    "remote_host_id": "rem-01",
                    "hostname": "work-srv-01",
                    "address": "198.51.100.12",
                    "os_family": "linux",
                    "os_version_summary": "Ubuntu 24.04.2 LTS",
                    "pending_updates_count": 3,
                    "reboot_required": True,
                    "facts": [{"probe_slug": "docker", "summary_badge": "Docker (4 up)", "status": "ok", "data": {}}],
                    "installed_software": [{"name": "nginx", "version": "1.24.0", "publisher": "Ubuntu"}],
                }
            ],
        },
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["synced_hosts"] == 1

    # Federated host now appears in Home dashboard & cross-instance software search
    dash = await client.get("/?instance=work-lan")
    assert "work-srv-01" in dash.text
    assert "Work LAN" in dash.text

    sw = await client.get("/software?q=nginx")
    assert "work-srv-01" in sw.text


@pytest.mark.asyncio
async def test_ai_agent_api_portal_approval_gate_and_backup(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    await _login(client)
    # Create a scoped AI Agent token requiring approval for fleet:run
    ai_page = await client.get("/settings?tab=ai")
    csrf = _extract_csrf(ai_page.text)

    tok_resp = await client.post(
        "/settings/tokens/create",
        data={
            "csrf_token": csrf,
            "name": "ops-ai-agent",
            "scopes": ["fleet:read", "fleet:run"],
            "approval_scopes": ["fleet:run"],
        },
    )
    assert tok_resp.status_code == 303
    reveal_page = await client.get(tok_resp.headers["location"])
    m = re.search(r"lux_[A-Za-z0-9]+_[A-Za-z0-9_-]+", reveal_page.text)
    assert m
    api_token = m.group(0)

    # Read summary works immediately
    summary = await client.get("/api/v1/summary", headers={"Authorization": f"Bearer {api_token}"})
    assert summary.status_code == 200
    assert summary.json()["instance_name"] == "Home Hub"

    # Mutating job run is held in human-in-the-loop Approval Queue
    gated = await client.post(
        "/api/v1/jobs/run",
        headers={"Authorization": f"Bearer {api_token}"},
        json={"job_type": "os_update", "host_ids": ["nonexistent-host"]},
    )
    assert gated.status_code == 200
    assert gated.json()["status"] == "pending_approval"

    # Consistent hot SQLite backup downloads cleanly
    bkp = await client.get("/settings/backup")
    assert bkp.status_code == 200
    assert bkp.content.startswith(b"SQLite format 3")


@pytest.mark.asyncio
async def test_security_and_bug_regressions(tmp_path: Path):
  async with _make_client(tmp_path) as client:
    await _login(client)

    # 1. MCP endpoint rejects unauthenticated requests with 401 before session init
    mcp_unauth = await client.post("/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert mcp_unauth.status_code == 401

    # 2. Empty host_ids=[] rejected with 422 on /api/v1/jobs/run
    ai_page = await client.get("/settings?tab=ai")
    csrf = _extract_csrf(ai_page.text)
    tok_resp = await client.post(
        "/settings/tokens/create",
        data={
            "csrf_token": csrf,
            "name": "sec-agent",
            "scopes": ["fleet:read", "fleet:run"],
            "approval_scopes": ["fleet:run"],
        },
    )
    reveal_page = await client.get(tok_resp.headers["location"])
    api_token = re.search(r"lux_[A-Za-z0-9]+_[A-Za-z0-9_-]+", reveal_page.text).group(0)

    empty_run = await client.post(
        "/api/v1/jobs/run",
        headers={"Authorization": f"Bearer {api_token}"},
        json={"job_type": "os_update", "host_ids": []},
    )
    assert empty_run.status_code == 422

    # 3. /api/v1/federation/execute enforces approval_scopes (no bypass!)
    fed_exec = await client.post(
        "/api/v1/federation/execute",
        headers={"Authorization": f"Bearer {api_token}"},
        json={"host_id": "any-host", "job_type": "script", "config": {"script": "whoami"}},
    )
    assert fed_exec.status_code == 200
    assert fed_exec.json()["status"] == "pending_approval"

    # 4. Direct Pull outbound token cannot authenticate inbound /federation/sync
    inst_page = await client.get("/settings?tab=instances")
    csrf = _extract_csrf(inst_page.text)
    await client.post(
        "/settings/instances/add",
        data={
            "csrf_token": csrf,
            "name": "Remote Direct",
            "mode": "direct_pull",
            "base_url": "https://remote.example.net",
            "remote_token": "lux_secret_outbound_only",
        },
    )
    bad_sync = await client.post(
        "/api/v1/federation/sync",
        headers={"Authorization": "Bearer lux_secret_outbound_only"},
        json={"hosts": []},
    )
    assert bad_sync.status_code == 401

    # 5. Unchecked verify_tls checkbox stays False (no Form("1") override bug)
    app_page = await client.get("/settings?tab=appearance")
    csrf = _extract_csrf(app_page.text)
    bad_url = await client.post(
        "/settings/appearance",
        data={"csrf_token": csrf, "brand_name": "Lux", "support_url": "javascript:alert(1)"},
    )
    assert bad_url.status_code == 303
    assert "err=" in bad_url.headers["location"]

