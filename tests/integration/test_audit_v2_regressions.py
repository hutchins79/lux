"""Regression tests covering all Audit v2 fixes (#38-#44)."""

from __future__ import annotations

import re
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from sqlalchemy import select

from lux.cli import _reset_password
from lux.config import Settings
from lux.db.models import AppSetting, Host, JobTemplate, RemoteInstance, User
from lux.main import create_app
from lux.notifications.dispatcher import send_ntfy
from lux.runners.linux_update import build_linux_update_script
from lux.runners.win_update import build_windows_update_script
from lux.security.auth import OneTimeSecretStore
from lux.security.vault import generate_master_key
from lux.transport.federation import ingest_remote_snapshot
from lux.transport.proxmox import validate_proxmox_node, validate_proxmox_snapname
from lux.web.deps import sanitize_outbound_url


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


class _NestedFormDetector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.depth = 0
        self.max_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "form":
            self.depth += 1
            self.max_depth = max(self.max_depth, self.depth)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self.depth = max(0, self.depth - 1)


@asynccontextmanager
async def _make_client(tmp_path: Path, **extra_settings):
    public_url = extra_settings.pop("public_url", "http://testserver")
    admin_password = extra_settings.pop("admin_password", "TestPassword123!")
    master_key = extra_settings.pop("master_key", generate_master_key())
    cfg = Settings(
        data_dir=tmp_path / "data",
        vault_dir=tmp_path / "data" / "vault",
        branding_dir=tmp_path / "data" / "branding",
        downloads_dir=tmp_path / "downloads",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'lux.db').as_posix()}",
        master_key=master_key,
        admin_password=admin_password,
        scheduler_enabled=False,
        public_url=public_url,
        **extra_settings,
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            yield client, app


async def _login(client: httpx.AsyncClient, username: str = "admin", password: str = "TestPassword123!") -> httpx.Response:
    r = await client.post("/login", data={"username": username, "password": password})
    return r


@pytest.mark.asyncio
async def test_fleet_html_no_nested_forms_and_css_cascade(tmp_path: Path) -> None:
    """#38: Verify zero nested <form> tags on '/' and correct Desktop Mobile Preview CSS cascade."""
    async with _make_client(tmp_path) as (client, _app):
        r = await _login(client)
        assert r.status_code == 303
        dash = await client.get("/")
        assert dash.status_code == 200
        csrf = _extract_csrf(dash.text)

        # Add a host so per-row Scan/Patch forms are also rendered
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "web-01", "address": "192.0.2.15", "os_family": "linux"},
        )
        for path in ("/", "/assets"):
            page = await client.get(path)
            assert page.status_code == 200
            detector = _NestedFormDetector()
            detector.feed(page.text)
            assert detector.max_depth <= 1, f"Nested <form> detected on '{path}': max_depth={detector.max_depth}"
            assert detector.depth == 0, f"Unclosed <form> detected on '{path}'"

        # Verify Desktop Mobile Preview rules appear AFTER data-viewport="mobile" and use overflow: clip
        css = (await client.get("/static/lux.css")).text
        vp_idx = css.find(':root[data-viewport="mobile"] .sidebar')
        preview_idx = css.find('@media (min-width: 960px)')
        assert vp_idx != -1 and preview_idx > vp_idx
        assert "overflow: clip;" in css[preview_idx:]


@pytest.mark.asyncio
async def test_session_revocation_rbac_and_sso_roles(tmp_path: Path) -> None:
    """#39 & #40: Verify live session_version revocation, GET /settings & /preview RBAC, and SSO role lookup."""
    async with _make_client(tmp_path) as (client, app):
        assert (await _login(client)).status_code == 303
        csrf = _extract_csrf((await client.get("/settings?tab=users")).text)

        # Create viewer and operator accounts
        await client.post(
            "/settings/users/create",
            data={"csrf_token": csrf, "username": "bob", "role": "operator", "password": "BobPassword123!"},
        )
        await client.post(
            "/settings/users/create",
            data={"csrf_token": csrf, "username": "alice", "role": "viewer", "password": "AlicePassword123!"},
        )

        rt = app.state.runtime
        async with rt.session_factory() as session:
            bob = (await session.execute(select(User).where(User.username == "bob"))).scalar_one()
            tpl = (await session.execute(select(JobTemplate).limit(1))).scalar_one()
            bob_id, tpl_id = bob.id, tpl.id

        # Separate client session for Bob (operator)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as bob_cli:
            assert (await _login(bob_cli, "bob", "BobPassword123!")).status_code == 303
            bob_dash = await bob_cli.get("/")
            assert bob_dash.status_code == 200
            assert 'href="/settings"' not in bob_dash.text
            bob_csrf = _extract_csrf(bob_dash.text)
            # #40: Operator cannot open GET /settings, CAN preview template
            assert (await bob_cli.get("/settings")).status_code == 403
            assert (await bob_cli.post(f"/jobs/templates/{tpl_id}/preview", data={"csrf_token": bob_csrf})).status_code == 200
            pal = await bob_cli.get("/search/palette")
            assert all(item["group"] != "Settings" for item in pal.json()["items"])

            # #39: Admin disables Bob -> Bob's existing cookie is immediately revoked!
            r_dis = await client.post(
                f"/settings/users/{bob_id}/update",
                data={"csrf_token": csrf, "role": "operator", "is_active": ""},
            )
            assert r_dis.status_code == 303
            revoked = await bob_cli.get("/")
            assert revoked.status_code == 303 and revoked.headers["location"] == "/login"

        # Separate client session for Alice (viewer) -> blocked from GET /settings AND template preview
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as alice_cli:
            assert (await _login(alice_cli, "alice", "AlicePassword123!")).status_code == 303
            alice_csrf = _extract_csrf((await alice_cli.get("/")).text)
            assert (await alice_cli.get("/settings")).status_code == 403
            assert (await alice_cli.post(f"/jobs/templates/{tpl_id}/preview", data={"csrf_token": alice_csrf})).status_code == 403

    # #39 & #85: Reverse-proxy SSO requires trusted_proxy_cidrs and explicit allow_sso_auto_viewer
    async with _make_client(
        tmp_path / "sso",
        trusted_auth_header="X-Remote-User",
        trusted_proxy_cidrs="127.0.0.1/32",
        allow_sso_auto_viewer=True,
        public_url="https://lux.example.com",
    ) as (
        sso_client,
        _sso_app,
    ):
        # Unknown SSO user gets viewer role when allow_sso_auto_viewer=True (200 on /, 403 on /settings)
        r_unk_dash = await sso_client.get("/", headers={"X-Remote-User": "unknown-sso"})
        assert r_unk_dash.status_code == 200
        r_unk_set = await sso_client.get("/settings", headers={"X-Remote-User": "unknown-sso"})
        assert r_unk_set.status_code == 403
        # Known admin SSO user gets 200 on /settings
        r_adm_set = await sso_client.get("/settings", headers={"X-Remote-User": "admin"})
        assert r_adm_set.status_code == 200

        # HTTPS public_url sets Secure flag on lux_session cookie
        r_login = await _login(sso_client)
        assert r_login.status_code == 303
        assert "secure" in r_login.headers.get("set-cookie", "").lower()


def test_security_validators_and_one_time_secret_owner() -> None:
    """#40 & #41: Verify OneTimeSecretStore owner binding, Proxmox validators, and outbound URL hardening."""
    store = OneTimeSecretStore()
    k = store.put({"token": "secret123"}, owner="admin")
    assert store.pop(k, owner="other-user") is None
    assert store.pop(k, owner="admin") == {"token": "secret123"}
    assert store.pop(k, owner="admin") is None

    assert validate_proxmox_node("pve-01") == "pve-01"
    for bad_node in ("../access", "pve/1", "-bad", "node with spaces"):
        with pytest.raises(ValueError):
            validate_proxmox_node(bad_node)

    assert validate_proxmox_snapname("lux-snap_1") == "lux-snap_1"
    with pytest.raises(ValueError):
        validate_proxmox_snapname("../evil")

    assert sanitize_outbound_url("https://hooks.example.com/notify/") == "https://hooks.example.com/notify"
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "javascript:alert(1)",
        "https://example.com\r\nX-Injected: 1",
    ):
        with pytest.raises(ValueError):
            sanitize_outbound_url(bad_url)


@pytest.mark.asyncio
async def test_service_restart_and_proxmox_node_rejected_in_routes(tmp_path: Path) -> None:
    """#41: Leading-dash service name and traversal proxmox_node rejected by HTTP routes."""
    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        csrf = _extract_csrf((await client.get("/")).text)

        # Reject traversal proxmox_node
        r_bad_pve = await client.post(
            "/hosts/add",
            data={
                "csrf_token": csrf,
                "hostname": "pve-bad",
                "address": "192.0.2.55",
                "proxmox_node": "../access/users",
            },
        )
        assert r_bad_pve.status_code == 303
        assert "err=" in r_bad_pve.headers["location"]

        # Add valid host, reject leading-dash service restart
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "lnx-svc", "address": "192.0.2.56", "os_family": "linux"},
        )
        async with app.state.runtime.session_factory() as session:
            h = (await session.execute(select(Host).where(Host.hostname == "lnx-svc"))).scalar_one()
            hid = h.id

        r_bad_svc = await client.post(
            f"/hosts/{hid}/service/restart",
            data={"csrf_token": csrf, "service_name": "--help"},
        )
        assert r_bad_svc.status_code == 303
        assert "Invalid+service+name" in r_bad_svc.headers["location"]


@pytest.mark.asyncio
async def test_cli_reset_password_updates_user_and_revokes_session(tmp_path: Path, monkeypatch) -> None:
    """#42: lux reset-password updates users table and invalidates previous admin cookies."""
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'lux.db').as_posix()}"
    monkeypatch.setenv("LUX_DATABASE_URL", db_url)
    monkeypatch.setenv("LUX_DATA_DIR", str(tmp_path / "data"))
    from lux.config import get_settings

    get_settings.cache_clear()
    try:
        async with _make_client(tmp_path) as (client, _app):
            assert (await _login(client, "admin", "TestPassword123!")).status_code == 303
            assert (await client.get("/")).status_code == 200

            await _reset_password("BrandNewPass456!")

            # Old cookie must be immediately rejected due to session_version bump
            assert (await client.get("/")).status_code == 303
            # Old password rejected, new password succeeds
            assert "err=" in (await _login(client, "admin", "TestPassword123!")).headers["location"]
            r_new = await _login(client, "admin", "BrandNewPass456!")
            assert r_new.status_code == 303 and r_new.headers["location"] == "/"
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_ntfy_unicode_title_and_digest_cron_anchor(tmp_path: Path) -> None:
    """#43: send_ntfy handles Unicode em-dash titles via JSON, and digest cron validates & anchors first run."""
    captured: dict = {}

    class _FakeResp:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

    async def _fake_post(self, url, **kwargs):
        captured["url"] = url
        captured["json"] = kwargs.get("json")
        captured["headers"] = kwargs.get("headers")
        return _FakeResp()

    with patch.object(httpx.AsyncClient, "post", new=_fake_post):
        await send_ntfy("https://ntfy.sh", "lux-ops", "Fleet Health Digest (HQ) — 100% Compliant", "All OK", token="tk_123")

    assert captured["url"] == "https://ntfy.sh"
    assert captured["json"]["topic"] == "lux-ops"
    assert "—" in captured["json"]["title"]

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        csrf = _extract_csrf((await client.get("/settings?tab=alerts")).text)

        # Invalid digest cron rejected
        r_bad = await client.post(
            "/settings/alerts/digest",
            data={"csrf_token": csrf, "digest_enabled": "1", "digest_cron": "not a cron"},
        )
        assert r_bad.status_code == 303 and "err=" in r_bad.headers["location"]

        # Valid digest cron saved; first scheduler check anchors baseline instead of firing immediately
        r_ok = await client.post(
            "/settings/alerts/digest",
            data={"csrf_token": csrf, "digest_enabled": "1", "digest_cron": "0 8 * * 1"},
        )
        assert r_ok.status_code == 303 and "ok=" in r_ok.headers["location"]
        fired = await app.state.runtime.scheduler.check_fleet_digest()
        assert fired is False
        async with app.state.runtime.session_factory() as session:
            anchor = await session.get(AppSetting, "digest_last_sent_at")
            assert anchor is not None and anchor.value


@pytest.mark.asyncio
async def test_federation_recreated_host_and_reboot_marker_and_heartbeat(tmp_path: Path) -> None:
    """#44: Recreated remote host ingests cleanly, reboot marker requires initiation, stale agent_online cleared."""
    # Reboot initiation marker distinct from reboot required
    lnx_no = build_linux_update_script(reboot_policy="never")
    assert "LUX_REBOOT_INITIATED=false" in lnx_no
    win_no = build_windows_update_script("r1", use_trampoline=False, reboot_policy="never")
    assert "LUX_REBOOT_INITIATED=true" in win_no and "LUX_REBOOT_INITIATED=false" in win_no

    async with _make_client(tmp_path) as (_client, app):
        rt = app.state.runtime
        async with rt.session_factory() as session:
            inst = RemoteInstance(name="Branch", slug="branch", mode="spoke_relay", status="online")
            session.add(inst)
            await session.commit()

            # First sync with remote_host_id='old-1'
            cnt1 = await ingest_remote_snapshot(
                session,
                inst,
                {"version": "0.2.0", "hosts": [{"remote_host_id": "old-1", "hostname": "branch-srv", "address": "198.51.100.10"}]},
            )
            assert cnt1 == 1

            # Second sync: host deleted & recreated on remote site with SAME hostname but new remote_host_id='new-2'
            cnt2 = await ingest_remote_snapshot(
                session,
                inst,
                {"version": "0.2.0", "hosts": [{"remote_host_id": "new-2", "hostname": "branch-srv", "address": "198.51.100.10"}]},
            )
            assert cnt2 == 1

            # Stale agent_online host with no live gateway stream gets marked offline by heartbeat check
            h = Host(
                hostname="ghost-agent",
                address="198.51.100.99",
                transport_mode="agent",
                agent_online=True,
                status="active",
            )
            session.add(h)
            await session.commit()
            hid = h.id

        with patch("lux.scheduler.cron._tcp_probe", new=AsyncMock(return_value=False)):
            await rt.scheduler.check_host_heartbeats()
            await rt.scheduler.check_host_heartbeats()

        async with rt.session_factory() as session:
            refreshed = await session.get(Host, hid)
            assert refreshed is not None
            assert refreshed.agent_online is False
            assert refreshed.status == "offline"


@pytest.mark.asyncio
async def test_v022_reboot_detection_reboot_action_and_desktop_drawer_css(tmp_path: Path) -> None:
    """#50, #51, #52: No PFRO false positives, 1-click Reboot Host UI/route, Desktop drawer CSS, API scope docs."""
    from lux.collectors.windows import WINDOWS_INVENTORY_PS1
    from lux.runners.orchestrator import _build_reboot_script

    assert "PendingFileRenameOperations" not in WINDOWS_INVENTORY_PS1
    assert "Component Based Servicing\\RebootPending" in WINDOWS_INVENTORY_PS1
    assert "WindowsUpdate\\Auto Update\\RebootRequired" in WINDOWS_INVENTORY_PS1
    assert "LUX_REBOOT_INITIATED=true" in _build_reboot_script("windows")
    assert "LUX_REBOOT_INITIATED=true" in _build_reboot_script("linux")

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        assets = await client.get("/assets")
        csrf = _extract_csrf(assets.text)
        assert "luxSubmitBulk('reboot')" in assets.text

        # Drawer icons must be hidden on Desktop via .btn.drawer-* specificity
        css = (await client.get("/static/lux.css")).text
        assert ".btn.drawer-close-btn, .btn.drawer-open-btn { display: none; }" in css
        assert ':root[data-viewport="mobile"] .btn.drawer-open-btn' in css

        # API scope docs explain fleet:breakglass
        settings_ai = await client.get("/settings?tab=ai")
        assert settings_ai.status_code == 200
        assert "qm guest exec" in settings_ai.text

        # Add a host with reboot_required=True and verify Host Detail renders Reboot Now + Reboot Host
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "win-reb", "address": "192.0.2.77", "os_family": "windows"},
        )
        async with app.state.runtime.session_factory() as session:
            h = (await session.execute(select(Host).where(Host.hostname == "win-reb"))).scalar_one()
            h.reboot_required = True
            await session.commit()
            hid = h.id

        detail = await client.get(f"/hosts/{hid}")
        assert detail.status_code == 200
        assert f'action="/hosts/{hid}/reboot"' in detail.text
        assert "Reboot Now" in detail.text
        assert "Reboot Host" in detail.text


@pytest.mark.asyncio
async def test_v023_host_edit_job_modal_and_filtered_runs(tmp_path: Path) -> None:
    """#54, #55, #56: Editable host name & quick edit, in-page host job modal, separated Templates/Runs tabs & filters."""
    from datetime import UTC, datetime, timedelta

    from lux.db.models import HostRunResult, JobRun

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        assets = await client.get("/assets")
        assert assets.status_code == 200
        assert 'id="edit-host-modal"' in assets.text
        csrf = _extract_csrf(assets.text)

        # Create two local hosts
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "alpha-node", "address": "192.0.2.10", "os_family": "linux"},
        )
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "beta-node", "address": "192.0.2.20", "os_family": "windows"},
        )

        async with app.state.runtime.session_factory() as session:
            h1 = (await session.execute(select(Host).where(Host.hostname == "alpha-node"))).scalar_one()
            h2 = (await session.execute(select(Host).where(Host.hostname == "beta-node"))).scalar_one()
            h1_id, h2_id = h1.id, h2.id

        # #54: Edit hostname, address, tags from Host Detail
        r_edit = await client.post(
            f"/hosts/{h1_id}/edit",
            data={
                "csrf_token": csrf,
                "hostname": "alpha-renamed",
                "address": "192.0.2.11",
                "os_family": "linux",
                "tags": "prod, web",
                "owner": "NetOps",
                "asset_tag": "AST-100",
            },
        )
        assert r_edit.status_code == 303
        assert r_edit.headers["location"].startswith(f"/hosts/{h1_id}?ok=")

        # Duplicate hostname rejected cleanly
        r_dup = await client.post(
            f"/hosts/{h1_id}/edit",
            data={
                "csrf_token": csrf,
                "hostname": "beta-node",
                "address": "192.0.2.11",
                "os_family": "linux",
            },
        )
        assert r_dup.status_code == 303 and "err=" in r_dup.headers["location"]

        # Quick edit with next_url="/assets" redirects to Asset Inventory, while external URL is rejected
        r_quick = await client.post(
            f"/hosts/{h1_id}/edit",
            data={
                "csrf_token": csrf,
                "next_url": "/assets",
                "hostname": "alpha-renamed",
                "address": "192.0.2.12",
                "os_family": "linux",
                "tags": "prod, edge",
            },
        )
        assert r_quick.status_code == 303 and r_quick.headers["location"].startswith("/assets?ok=")

        r_open_redir = await client.post(
            f"/hosts/{h1_id}/edit",
            data={
                "csrf_token": csrf,
                "next_url": "https://evil.example/phish",
                "hostname": "alpha-renamed",
                "address": "192.0.2.12",
                "os_family": "linux",
                "tags": "prod, edge",
            },
        )
        assert r_open_redir.status_code == 303 and r_open_redir.headers["location"].startswith(f"/hosts/{h1_id}?ok=")

        async with app.state.runtime.session_factory() as session:
            refreshed = await session.get(Host, h1_id)
            assert refreshed is not None
            assert refreshed.hostname == "alpha-renamed"
            assert refreshed.address == "192.0.2.12"
            assert refreshed.tags == ["prod", "edge"]

            # Seed two JobRuns with HostRunResults for #55 and #56
            now = datetime.now(UTC)
            run_fail = JobRun(
                job_name="Alpha Inventory Failure",
                job_type="inventory",
                triggered_by="admin",
                rollout_strategy="parallel",
                status="failed",
                summary={"total": 1, "succeeded": 0, "failed": 1},
                started_at=now - timedelta(seconds=45),
                finished_at=now - timedelta(seconds=10),
            )
            run_ok = JobRun(
                job_name="Beta Patch Success",
                job_type="os_update",
                triggered_by="scheduler",
                rollout_strategy="serial",
                status="succeeded",
                summary={"total": 1, "succeeded": 1, "failed": 0},
                started_at=now - timedelta(seconds=90),
                finished_at=now - timedelta(seconds=30),
            )
            session.add_all([run_fail, run_ok])
            await session.flush()

            res_fail = HostRunResult(
                job_run_id=run_fail.id,
                host_id=h1_id,
                hostname="alpha-renamed",
                transport_used="ssh",
                status="failed",
                exit_code=1,
                stdout_log="Connecting to alpha-renamed...",
                stderr_log="Permission denied",
                started_at=now - timedelta(seconds=45),
                finished_at=now - timedelta(seconds=10),
            )
            res_ok = HostRunResult(
                job_run_id=run_ok.id,
                host_id=h2_id,
                hostname="beta-node",
                transport_used="agent",
                status="succeeded",
                exit_code=0,
                stdout_log="All updates installed.",
                stderr_log="",
                started_at=now - timedelta(seconds=90),
                finished_at=now - timedelta(seconds=30),
            )
            session.add_all([res_fail, res_ok])
            await session.commit()
            res_fail_id = res_fail.id

        # #55: Host Detail renders in-page modal & JSON endpoint returns stdout/stderr
        detail = await client.get(f"/hosts/{h1_id}")
        assert detail.status_code == 200
        assert 'id="host-edit-hostname"' in detail.text
        assert 'id="host-run-modal"' in detail.text
        assert f"luxOpenHostRunModal('{h1_id}', '{res_fail_id}')" in detail.text

        modal_resp = await client.get(f"/hosts/{h1_id}/runs/{res_fail_id}")
        assert modal_resp.status_code == 200
        payload = modal_resp.json()
        assert payload["job_name"] == "Alpha Inventory Failure"
        assert payload["status"] == "failed"
        assert payload["exit_code"] == 1
        assert "Connecting to alpha-renamed" in payload["stdout_log"]
        assert "Permission denied" in payload["stderr_log"]

        # Cross-host lookup must return 404
        assert (await client.get(f"/hosts/{h2_id}/runs/{res_fail_id}")).status_code == 404

        # #56: Jobs & Vault separates Templates and Runs tabs and supports multi-criteria run filters
        jobs_default = await client.get("/jobs")
        assert jobs_default.status_code == 200
        assert 'data-tab-target="jobs-templates"' in jobs_default.text
        assert 'data-tab-target="jobs-runs"' in jobs_default.text
        assert 'id="jobs-templates" class="tab-panel active"' in jobs_default.text
        assert 'id="jobs-runs" class="tab-panel "' in jobs_default.text
        assert "Alpha Inventory Failure" in jobs_default.text
        assert "Beta Patch Success" in jobs_default.text

        jobs_filtered = await client.get(
            f"/jobs?run_host={h1_id}&run_status=failed&run_type=inventory&run_q=Alpha"
        )
        assert jobs_filtered.status_code == 200
        assert 'id="jobs-runs" class="tab-panel active"' in jobs_filtered.text
        assert "Alpha Inventory Failure" in jobs_filtered.text
        assert "Beta Patch Success" not in jobs_filtered.text


@pytest.mark.asyncio
async def test_v024_separate_dashboard_home_and_asset_inventory(tmp_path: Path) -> None:
    """#57: Dedicated Dashboard (/) home page separate from Asset Inventory (/assets)."""
    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        dash = await client.get("/")
        assert dash.status_code == 200
        assert "<title>Dashboard" in dash.text
        assert "Hosts Needing Attention" in dash.text
        assert "Recent Job Runs" in dash.text
        assert "Upcoming Schedules" in dash.text
        assert "Sites &amp; Discovery" in dash.text
        assert 'href="/assets"' in dash.text
        assert 'id="bulk-action-form"' not in dash.text

        assets = await client.get("/assets")
        assert assets.status_code == 200
        assert "<title>Asset Inventory" in assets.text
        assert 'id="bulk-action-form"' in assets.text
        assert 'class="kpi-grid"' not in assets.text

        # Add a host needing attention and verify it surfaces on Dashboard & in Asset Inventory
        csrf = _extract_csrf(assets.text)
        r_add = await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "srv-reboot", "address": "192.0.2.44", "os_family": "windows"},
        )
        assert r_add.status_code == 303 and r_add.headers["location"].startswith("/assets?ok=")

        async with app.state.runtime.session_factory() as session:
            h = (await session.execute(select(Host).where(Host.hostname == "srv-reboot"))).scalar_one()
            h.reboot_required = True
            h.pending_updates_count = 3
            await session.commit()

        dash_after = await client.get("/")
        assert "srv-reboot" in dash_after.text
        assert "3 updates" in dash_after.text
        assert "Reboot" in dash_after.text

        # Command palette includes both Dashboard (/) and Asset Inventory (/assets)
        pal = (await client.get("/search/palette")).json()["items"]
        urls = {item["title"]: item["url"] for item in pal}
        assert urls.get("Dashboard") == "/"
        assert urls.get("Asset Inventory") == "/assets"


@pytest.mark.asyncio
async def test_v025_agent_reveal_server_types_and_docker_collector(tmp_path: Path) -> None:
    """#58, #59, #60: Reveal agent commands after creation, server_type selection/filtering, no Proxmox tab, Docker/Dockge."""
    from lux.collectors.ingest import ingest_host_inventory
    from lux.collectors.linux import LINUX_INVENTORY_SH
    from lux.db.models import AgentEnrollment

    # #60: Linux collector falls back to sudo -n docker and inspects Compose/Dockge stacks instead of silent 0 up
    assert "sudo -n docker ps -a --format '{{json .}}'" in LINUX_INVENTORY_SH
    assert "compose ls --all --format json" in LINUX_INVENTORY_SH
    assert "Docker (no socket access)" in LINUX_INVENTORY_SH

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        nets = await client.get("/networks")
        assert nets.status_code == 200
        assert 'data-tab-target="net-proxmox"' not in nets.text
        csrf = _extract_csrf(nets.text)

        # #58: Create enrollment token, navigate back later, and reveal install commands via JSON endpoint
        r_enr = await client.post(
            "/agents/enrollments/create",
            data={"csrf_token": csrf, "label": "Office Linux & Windows", "expires_hours": "72"},
        )
        assert r_enr.status_code == 303 and "/settings?tab=credentials" in r_enr.headers["location"]

        async with app.state.runtime.session_factory() as session:
            enr = (await session.execute(select(AgentEnrollment).where(AgentEnrollment.label == "Office Linux & Windows"))).scalar_one()
            assert enr.encrypted_token is not None
            enr_id = enr.id

        creds_after = await client.get("/settings?tab=credentials")
        assert f"luxRevealEnrollmentCommands('{enr_id}')" in creds_after.text

        cmd_resp = await client.get(f"/agents/enrollments/{enr_id}/commands")
        assert cmd_resp.status_code == 200
        cdata = cmd_resp.json()
        assert cdata["label"] == "Office Linux & Windows"
        assert "lux_enr_" in cdata["win_cmd"] and "powershell" in cdata["win_cmd"].lower() or "irm " in cdata["win_cmd"].lower() or "Invoke-WebRequest" in cdata["win_cmd"]
        assert "lux_enr_" in cdata["linux_cmd"] and "curl " in cdata["linux_cmd"]

        # Legacy pre-v0.2.5 token (encrypted_token=None) shows Rotate & Reveal and upgrades cleanly
        async with app.state.runtime.session_factory() as session:
            enr = await session.get(AgentEnrollment, enr_id)
            enr.encrypted_token = None
            await session.commit()
        creds_legacy = await client.get("/settings?tab=credentials")
        assert f'action="/agents/enrollments/{enr_id}/rotate"' in creds_legacy.text
        r_rot = await client.post(f"/agents/enrollments/{enr_id}/rotate", data={"csrf_token": csrf})
        assert r_rot.status_code == 303 and "reveal=" in r_rot.headers["location"]
        assert (await client.get(f"/agents/enrollments/{enr_id}/commands")).status_code == 200

        # Revoking clears encrypted_token and blocks future reveal
        r_rev = await client.post(f"/agents/enrollments/{enr_id}/revoke", data={"csrf_token": csrf})
        assert r_rev.status_code == 303
        assert (await client.get(f"/agents/enrollments/{enr_id}/commands")).status_code == 400

        # #59: Selectable server_type on Add Host, Edit Host, and Asset Inventory filter; no Proxmox clutter in Add Host
        assets = await client.get("/assets")
        assert "Proxmox Server (Optional)" not in assets.text
        assert 'name="server_type"' in assets.text

        await client.post(
            "/hosts/add",
            data={
                "csrf_token": csrf,
                "hostname": "dockge-01",
                "address": "192.0.2.50",
                "os_family": "linux",
                "server_type": "docker",
            },
        )
        await client.post(
            "/hosts/add",
            data={
                "csrf_token": csrf,
                "hostname": "truenas-01",
                "address": "192.0.2.51",
                "os_family": "linux",
                "server_type": "nas",
            },
        )

        docker_only = await client.get("/assets?server_type=docker")
        assert docker_only.status_code == 200
        assert "dockge-01" in docker_only.text and "Docker Host" in docker_only.text
        assert "truenas-01" not in docker_only.text

        # #60: Ingest rich Docker/Dockge fact and verify Host Detail renders Docker & Stacks card cleanly
        async with app.state.runtime.session_factory() as session:
            dh = (await session.execute(select(Host).where(Host.hostname == "dockge-01"))).scalar_one()
            dh_id = dh.id
            await ingest_host_inventory(
                session,
                dh,
                {
                    "os_family": "linux",
                    "os_version_summary": "Ubuntu 24.04 LTS",
                    "facts": [
                        {
                            "probe_slug": "docker",
                            "summary_badge": "Docker (3 up · 2 stacks)",
                            "status": "ok",
                            "data": {
                                "version": "Docker version 27.3.1",
                                "dockge": True,
                                "running_containers": 3,
                                "stopped_containers": 0,
                                "total_containers": 3,
                                "stacks": [
                                    {"name": "dockge", "running": 1, "total": 1, "status": "running(1)"},
                                    {"name": "lux", "running": 2, "total": 2, "status": "running(2)"},
                                ],
                                "containers": [
                                    {"name": "dockge", "image": "louislam/dockge:1", "state": "running", "status": "Up 5 days", "stack": "dockge"},
                                    {"name": "lux", "image": "ghcr.io/hutchins79/lux:latest", "state": "running", "status": "Up 2 hours", "stack": "lux"},
                                ],
                            },
                        }
                    ],
                },
            )
            await session.commit()

        detail = await client.get(f"/hosts/{dh_id}")
        assert detail.status_code == 200
        assert "Docker &amp; Stacks" in detail.text
        assert "Dockge" in detail.text
        assert "Docker (3 up · 2 stacks)" in detail.text
        assert "louislam/dockge:1" in detail.text


@pytest.mark.asyncio
async def test_v026_fleet_actions_run_retry_schedule_now_docker_and_quick_exec(tmp_path: Path) -> None:
    """#61-#65: Scan All / Patch Pending / Reboot Pending / Reboot All, Bulk Type, Run Retry, Schedule Run Now, Docker controls, Quick Command."""
    from datetime import UTC, datetime

    from lux.db.models import HostRunResult, JobRun, JobTemplate, Schedule

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        dash = await client.get("/")
        assert dash.status_code == 200
        assert 'value="scan_all"' in dash.text
        assert 'value="reboot_all"' in dash.text
        assert 'value="reboot_pending"' in dash.text
        csrf = _extract_csrf(dash.text)

        assets = await client.get("/assets")
        assert assets.status_code == 200
        assert 'value="scan_all"' in assets.text
        assert 'value="reboot_all"' in assets.text
        assert "luxSubmitBulk('set_type')" in assets.text

        # Create 3 hosts: one reboot_required, one maintenance_mode, one normal
        for hn, ip in (("srv-1", "192.0.2.61"), ("srv-2", "192.0.2.62"), ("srv-maint", "192.0.2.63")):
            await client.post(
                "/hosts/add",
                data={"csrf_token": csrf, "hostname": hn, "address": ip, "os_family": "linux"},
            )
        async with app.state.runtime.session_factory() as session:
            h1 = (await session.execute(select(Host).where(Host.hostname == "srv-1"))).scalar_one()
            h2 = (await session.execute(select(Host).where(Host.hostname == "srv-2"))).scalar_one()
            hm = (await session.execute(select(Host).where(Host.hostname == "srv-maint"))).scalar_one()
            h1.reboot_required = True
            h1.pending_updates_count = 2
            hm.reboot_required = True
            hm.maintenance_mode = True
            await session.commit()
            h1_id, h2_id, hm_id = h1.id, h2.id, hm.id

        # Bulk set_type
        r_type = await client.post(
            "/hosts/bulk",
            data={"csrf_token": csrf, "action": "set_type", "server_type": "docker", "host_ids": [h1_id, h2_id]},
        )
        assert r_type.status_code == 303 and "ok=" in r_type.headers["location"]
        async with app.state.runtime.session_factory() as session:
            assert (await session.get(Host, h1_id)).server_type == "docker"
            assert (await session.get(Host, h2_id)).server_type == "docker"

        # Mock orchestrator so fleet-actions & triggers don't spawn background SSH connections
        started_calls: list[dict] = []

        async def _fake_start(**kwargs):
            started_calls.append(kwargs)
            return "fake-run-123"

        async def _fake_start_tpl(tpl_id, **kwargs):
            started_calls.append({"template_id": tpl_id, **kwargs})
            return "fake-sched-run-456"

        with (
            patch.object(app.state.runtime.orchestrator, "create_and_start_run", side_effect=_fake_start),
            patch.object(app.state.runtime.orchestrator, "start_from_template", side_effect=_fake_start_tpl),
        ):
            # #61: Scan All hits all 3 local hosts
            r_scan_all = await client.post(
                "/hosts/fleet-action",
                data={"csrf_token": csrf, "action": "scan_all", "next_url": "/"},
            )
            assert r_scan_all.status_code == 303 and r_scan_all.headers["location"] == "/runs/fake-run-123"
            assert set(started_calls[-1]["host_ids"]) == {h1_id, h2_id, hm_id}
            assert started_calls[-1]["job_type"] == "inventory"

            # #61: Reboot Pending hits ONLY h1 (skips maintenance_mode hm)
            r_reb_p = await client.post(
                "/hosts/fleet-action",
                data={"csrf_token": csrf, "action": "reboot_pending", "next_url": "/assets"},
            )
            assert r_reb_p.status_code == 303 and r_reb_p.headers["location"] == "/runs/fake-run-123"
            assert started_calls[-1]["host_ids"] == [h1_id]
            assert started_calls[-1]["job_type"] == "reboot"

            # #61: Reboot All hits h1 and h2 (skips maintenance_mode hm)
            r_reb_all = await client.post(
                "/hosts/fleet-action",
                data={"csrf_token": csrf, "action": "reboot_all", "next_url": "/assets"},
            )
            assert r_reb_all.status_code == 303 and r_reb_all.headers["location"] == "/runs/fake-run-123"
            assert set(started_calls[-1]["host_ids"]) == {h1_id, h2_id}

            # #64: Docker container action rejects unsafe name and allows valid restart
            r_bad_docker = await client.post(
                f"/hosts/{h1_id}/docker/action",
                data={"csrf_token": csrf, "container_name": "bad;rm -rf /", "docker_action": "restart"},
            )
            assert r_bad_docker.status_code == 303 and "err=" in r_bad_docker.headers["location"]

            r_ok_docker = await client.post(
                f"/hosts/{h1_id}/docker/action",
                data={"csrf_token": csrf, "container_name": "dockge", "docker_action": "restart"},
            )
            assert r_ok_docker.status_code == 303 and r_ok_docker.headers["location"] == "/runs/fake-run-123"
            assert "docker restart 'dockge'" in started_calls[-1]["config"]["script"]

            # #65: Quick Command on Host Detail
            r_exec = await client.post(
                f"/hosts/{h1_id}/exec",
                data={"csrf_token": csrf, "label": "Check Disk", "script": "df -h"},
            )
            assert r_exec.status_code == 303 and r_exec.headers["location"] == "/runs/fake-run-123"
            assert started_calls[-1]["job_name"] == "Check Disk"
            assert started_calls[-1]["config"]["script"] == "df -h"

            # #62: Run Console Retry Failed targets only failed host
            async with app.state.runtime.session_factory() as session:
                run = JobRun(
                    job_name="Mixed Run",
                    job_type="inventory",
                    triggered_by="admin",
                    rollout_strategy="parallel",
                    status="partial",
                    summary={"total": 2, "succeeded": 1, "failed": 1},
                    started_at=datetime.now(UTC),
                )
                session.add(run)
                await session.flush()
                session.add_all([
                    HostRunResult(job_run_id=run.id, host_id=h1_id, hostname="srv-1", status="succeeded"),
                    HostRunResult(job_run_id=run.id, host_id=h2_id, hostname="srv-2", status="failed"),
                ])
                await session.commit()
                mixed_run_id = run.id

            run_pg = await client.get(f"/runs/{mixed_run_id}")
            assert run_pg.status_code == 200
            assert "Retry Failed (1)" in run_pg.text
            assert f'href="/hosts/{h1_id}"' in run_pg.text

            r_retry = await client.post(f"/runs/{mixed_run_id}/retry-failed", data={"csrf_token": csrf})
            assert r_retry.status_code == 303 and r_retry.headers["location"] == "/runs/fake-run-123"
            assert started_calls[-1]["host_ids"] == [h2_id]

            # #63: Schedule Run Now
            async with app.state.runtime.session_factory() as session:
                tpl = (await session.execute(select(JobTemplate).limit(1))).scalar_one()
                sched = Schedule(
                    name="Nightly Check",
                    job_template_id=tpl.id,
                    target_selector={"os_family": "linux"},
                    cron_expr="0 3 * * *",
                    timezone="UTC",
                    is_enabled=True,
                )
                session.add(sched)
                await session.commit()
                sched_id = sched.id

            sched_pg = await client.get("/schedules")
            assert f'action="/schedules/{sched_id}/run-now"' in sched_pg.text
            r_now = await client.post(f"/schedules/{sched_id}/run-now", data={"csrf_token": csrf})
            assert r_now.status_code == 303 and r_now.headers["location"] == "/runs/fake-sched-run-456"
            assert started_calls[-1]["target_selector"] == {"os_family": "linux"}


@pytest.mark.asyncio
async def test_v027_proxmox_collector_modal_copy_and_linux_nosudo_toggle(tmp_path: Path) -> None:
    """#66, #67, #68: Proxmox PATH/sudo/guest list + SSH controls, modal dialog copy fix, Linux sudo/no-sudo toggle."""
    from lux.branding.service import BrandingConfig
    from lux.collectors.ingest import ingest_host_inventory
    from lux.collectors.linux import LINUX_INVENTORY_SH
    from lux.db.models import AgentEnrollment
    from lux.transport.agent_hub import build_agent_install_linux
    from lux.transport.ssh_client import build_linux_openssh_bootstrap

    # #66: Linux collector adds /usr/sbin to PATH and reports explicit root/sudo warning instead of silent 0 VM
    assert ":/usr/sbin:/sbin:/usr/local/sbin" in LINUX_INVENTORY_SH
    assert "PVE (needs root/sudo)" in LINUX_INVENTORY_SH
    assert 'run_priv("qm", "list")' in LINUX_INVENTORY_SH
    assert 'run_priv("pct", "list")' in LINUX_INVENTORY_SH

    # #68: Linux builders support use_sudo=True and use_sudo=False
    ssh_sudo = build_linux_openssh_bootstrap("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@lux", "lux-agent", use_sudo=True)
    ssh_root = build_linux_openssh_bootstrap("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@lux", "lux-agent", use_sudo=False)
    assert ssh_sudo.startswith("sudo sh -c ")
    assert ssh_root.startswith("sh -c ") and not ssh_root.startswith("sudo ")

    bcfg = BrandingConfig()
    ag_sudo = build_agent_install_linux("http://lux.local:8080", "lux_enr_abc", bcfg, use_sudo=True)
    ag_root = build_agent_install_linux("http://lux.local:8080", "lux_enr_abc", bcfg, use_sudo=False)
    assert "sudo curl -fsSL" in ag_sudo
    assert "sudo " not in ag_root and "curl -fsSL" in ag_root

    async with _make_client(tmp_path) as (client, app):
        await _login(client)

        # #67: lux.js appends fallback copy textarea inside active <dialog> so HTTP copy inside modals works
        js = (await client.get("/static/lux.js")).text
        assert 'btn.closest("dialog")' in js
        assert "window.luxToggleSudo" in js

        # #68: Settings Credentials renders No sudo (root) toggle on SSH key
        creds_pg = await client.get("/settings?tab=credentials")
        csrf = _extract_csrf(creds_pg.text)
        await client.post(
            "/settings/credentials/generate-ssh",
            data={"csrf_token": csrf, "name": "pve-key", "username": "lux-agent"},
        )
        creds_after = await client.get("/settings?tab=credentials")
        assert "luxToggleSudo" in creds_after.text
        assert "data-cmd-nosudo=" in creds_after.text

        # #68: Compiled Agent /commands returns linux_cmd_nosudo without sudo
        await client.post(
            "/agents/enrollments/create",
            data={"csrf_token": csrf, "label": "Root Linux Test", "expires_hours": "24"},
        )
        async with app.state.runtime.session_factory() as session:
            enr = (await session.execute(select(AgentEnrollment).where(AgentEnrollment.label == "Root Linux Test"))).scalar_one()
            enr_id = enr.id
        cdata = (await client.get(f"/agents/enrollments/{enr_id}/commands")).json()
        assert "sudo curl" in cdata["linux_cmd"]
        assert "sudo " not in cdata["linux_cmd_nosudo"] and "curl -fsSL" in cdata["linux_cmd_nosudo"]

        # #66: Proxmox VE + ZFS facts render cleanly on Host Detail and SSH guest control validates & runs
        await client.post(
            "/hosts/add",
            data={
                "csrf_token": csrf,
                "hostname": "pve-node1",
                "address": "192.0.2.90",
                "os_family": "linux",
                "server_type": "proxmox",
            },
        )
        async with app.state.runtime.session_factory() as session:
            ph = (await session.execute(select(Host).where(Host.hostname == "pve-node1"))).scalar_one()
            ph_id = ph.id
            await ingest_host_inventory(
                session,
                ph,
                {
                    "os_family": "linux",
                    "os_version_summary": "Debian GNU/Linux 13 (trixie)",
                    "facts": [
                        {
                            "probe_slug": "proxmox",
                            "summary_badge": "PVE (2/3 VM · 1 LXC)",
                            "status": "ok",
                            "data": {
                                "version": "pve-manager/9.3.1",
                                "running_vms": 2,
                                "total_vms": 3,
                                "running_lxc": 1,
                                "total_lxc": 1,
                                "guests": [
                                    {"vmid": 100, "name": "media-srv", "type": "qemu", "status": "running", "mem_mb": 8192, "disk_gb": "64.00"},
                                    {"vmid": 101, "name": "win11-lab", "type": "qemu", "status": "stopped", "mem_mb": 4096, "disk_gb": "80.00"},
                                    {"vmid": 200, "name": "dns-ct", "type": "lxc", "status": "running", "mem_mb": 0, "disk_gb": ""},
                                ],
                            },
                        },
                        {
                            "probe_slug": "zfs",
                            "summary_badge": "ZFS (1 pool · ONLINE)",
                            "status": "ok",
                            "data": {
                                "pools": [{"name": "rpool", "size": "1.8T", "alloc": "420G", "free": "1.4T", "cap": "23%", "health": "ONLINE"}],
                            },
                        },
                    ],
                },
            )
            await session.commit()

        detail = await client.get(f"/hosts/{ph_id}")
        assert detail.status_code == 200
        assert "Proxmox VE &mdash; VMs &amp; Containers" in detail.text
        assert "PVE (2/3 VM · 1 LXC)" in detail.text
        assert "media-srv" in detail.text and "dns-ct" in detail.text
        assert "ZFS Storage Pools" in detail.text and "rpool" in detail.text

        # Guest action rejects invalid VMID and accepts valid reboot
        started: list[dict] = []

        async def _fake_start(**kwargs):
            started.append(kwargs)
            return "pve-run-789"

        with patch.object(app.state.runtime.orchestrator, "create_and_start_run", side_effect=_fake_start):
            r_bad = await client.post(
                f"/hosts/{ph_id}/proxmox/guest-action",
                data={"csrf_token": csrf, "vmid": "100;id", "guest_type": "qemu", "guest_action": "reboot"},
            )
            assert r_bad.status_code == 303 and "err=" in r_bad.headers["location"]

            r_ok = await client.post(
                f"/hosts/{ph_id}/proxmox/guest-action",
                data={"csrf_token": csrf, "vmid": "100", "guest_type": "qemu", "guest_action": "reboot"},
            )
            assert r_ok.status_code == 303 and r_ok.headers["location"] == "/runs/pve-run-789"
            assert "/usr/sbin/qm reboot 100" in started[-1]["config"]["script"]


@pytest.mark.asyncio
async def test_v028_sudo_install_cmd_credentials_agents_and_self_reboot_guard(tmp_path: Path) -> None:
    """#69, #70, #71: Auto-install sudo & standalone sudo cmd, Credentials & Agents merge, self-aware Lux reboot guard."""
    from lux.collectors.ingest import ingest_host_inventory
    from lux.transport.ssh_client import build_linux_install_sudo_cmd, build_linux_openssh_bootstrap

    # #69: Linux SSH bootstrap auto-installs sudo if missing, and standalone sudo installer works cleanly
    boot = build_linux_openssh_bootstrap("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@lux", "lux-agent", use_sudo=False)
    assert "apt-get install -y -qq sudo" in boot
    sudo_one = build_linux_install_sudo_cmd("lux-agent")
    assert sudo_one.startswith("sh -c ") and "apt-get install -y sudo" in sudo_one and "NOPASSWD: ALL" in sudo_one

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        app.state.runtime.settings.public_url = "http://192.0.2.200:8080"

        # #70: Settings Credentials & Agents hosts both SSH keys (with sudo installer) and Compiled Agents
        creds_pg = await client.get("/settings?tab=credentials")
        assert creds_pg.status_code == 200
        assert "Credentials &amp; Agents" in creds_pg.text
        assert 'id="compiled-agents"' in creds_pg.text
        assert 'id="agent-cmd-modal"' in creds_pg.text
        csrf = _extract_csrf(creds_pg.text)

        await client.post(
            "/settings/credentials/generate-ssh",
            data={"csrf_token": csrf, "name": "linux-key", "username": "lux-agent"},
        )
        creds_after = await client.get("/settings?tab=credentials")
        assert "lnx-sudo-" in creds_after.text

        # #71: Self-aware Lux Server detection (by public_url IP AND by Docker container fact)
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "lux-host-ip", "address": "192.0.2.200", "os_family": "linux"},
        )
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "lux-host-docker", "address": "192.0.2.201", "os_family": "linux"},
        )
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "worker-01", "address": "192.0.2.202", "os_family": "linux"},
        )

        async with app.state.runtime.session_factory() as session:
            h_ip = (await session.execute(select(Host).where(Host.hostname == "lux-host-ip"))).scalar_one()
            h_dk = (await session.execute(select(Host).where(Host.hostname == "lux-host-docker"))).scalar_one()
            h_wk = (await session.execute(select(Host).where(Host.hostname == "worker-01"))).scalar_one()
            h_ip.reboot_required = True
            h_dk.reboot_required = True
            h_wk.reboot_required = True
            await ingest_host_inventory(
                session,
                h_dk,
                {
                    "os_family": "linux",
                    "reboot_required": True,
                    "facts": [
                        {
                            "probe_slug": "docker",
                            "summary_badge": "Docker (1 up)",
                            "status": "ok",
                            "data": {
                                "containers": [
                                    {"name": "lux", "image": "ghcr.io/hutchins79/lux:latest", "state": "running", "status": "Up 1h", "stack": "lux"}
                                ]
                            },
                        }
                    ],
                },
            )
            await session.commit()
            h_ip_id, h_dk_id, h_wk_id = h_ip.id, h_dk.id, h_wk.id

        # Asset Inventory and Host Detail display Lux Server badge and single-host warning
        assets = await client.get("/assets")
        assert "Lux Server" in assets.text
        detail_self = await client.get(f"/hosts/{h_ip_id}")
        assert "Lux Server" in detail_self.text
        assert "running Lux itself" in detail_self.text

        started: list[dict] = []

        async def _fake_start(**kwargs):
            started.append(kwargs)
            return "safe-run-999"

        with patch.object(app.state.runtime.orchestrator, "create_and_start_run", side_effect=_fake_start):
            # Reboot All skips BOTH self-detected Lux hosts and only reboots worker-01
            r_all = await client.post(
                "/hosts/fleet-action",
                data={"csrf_token": csrf, "action": "reboot_all", "next_url": "/assets"},
            )
            assert r_all.status_code == 303
            assert "/runs/safe-run-999?ok=" in r_all.headers["location"]
            assert "Skipped+Lux+server" in r_all.headers["location"]
            assert started[-1]["host_ids"] == [h_wk_id]

            # Reboot Pending also skips Lux Server hosts
            r_pend = await client.post(
                "/hosts/fleet-action",
                data={"csrf_token": csrf, "action": "reboot_pending", "next_url": "/assets"},
            )
            assert r_pend.status_code == 303 and started[-1]["host_ids"] == [h_wk_id]

            # Bulk Reboot selecting ONLY Lux Server refuses safely without launching a run
            before_cnt = len(started)
            r_bulk_self = await client.post(
                "/hosts/bulk",
                data={"csrf_token": csrf, "action": "reboot", "host_ids": [h_ip_id, h_dk_id]},
            )
            assert r_bulk_self.status_code == 303 and "Skipped+Lux+server" in r_bulk_self.headers["location"]
            assert len(started) == before_cnt

            # Scan All still scans ALL 3 hosts including Lux Server
            r_scan = await client.post(
                "/hosts/fleet-action",
                data={"csrf_token": csrf, "action": "scan_all", "next_url": "/assets"},
            )
            assert r_scan.status_code == 303 and set(started[-1]["host_ids"]) == {h_ip_id, h_dk_id, h_wk_id}


@pytest.mark.asyncio
async def test_v029_posix_linux_fallback_and_in_page_host_actions(tmp_path: Path) -> None:
    """#72, #73: Full POSIX sh fallback when python3 is absent, and in-page JSON/SSE modal for all Host Detail actions."""
    from lux.collectors.linux import LINUX_INVENTORY_SH

    # #72: LINUX_INVENTORY_SH checks for python3 first, then falls back to full POSIX sh collector with Docker/PVE/ZFS
    assert "if command -v python3 >/dev/null 2>&1; then" in LINUX_INVENTORY_SH
    fallback_part = LINUX_INVENTORY_SH.split("\nelse\n", 1)[1]
    assert "com.docker.compose.project" in fallback_part
    assert "sudo -n docker ps -a" in fallback_part
    assert "pveversion" in fallback_part
    assert "zpool list" in fallback_part
    assert "dpkg-query" in fallback_part

    async with _make_client(tmp_path) as (client, app):
        await _login(client)
        assets = await client.get("/assets")
        csrf = _extract_csrf(assets.text)
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "staxx-01", "address": "192.0.2.81", "os_family": "linux", "server_type": "docker"},
        )
        async with app.state.runtime.session_factory() as session:
            h = (await session.execute(select(Host).where(Host.hostname == "staxx-01"))).scalar_one()
            hid = h.id

        # #73: Host Detail renders data-host-action on actions and live streaming modal JS
        detail = await client.get(f"/hosts/{hid}")
        assert detail.status_code == 200
        assert 'data-host-action="1"' in detail.text
        assert "window.luxHandleHostActionSubmit" in detail.text
        assert "EventSource(" in detail.text

        # #73: AJAX / Accept: application/json requests return JSON run metadata instead of 303 redirect
        async def _fake_start(**kwargs):
            return "live-modal-run-1"

        with patch.object(app.state.runtime.orchestrator, "create_and_start_run", side_effect=_fake_start):
            hdrs = {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}
            for url, payload in (
                (f"/hosts/{hid}/scan", {"csrf_token": csrf}),
                (f"/hosts/{hid}/update", {"csrf_token": csrf}),
                (f"/hosts/{hid}/reboot", {"csrf_token": csrf}),
                (f"/hosts/{hid}/exec", {"csrf_token": csrf, "script": "uptime", "label": "Check Uptime"}),
                (f"/hosts/{hid}/docker/action", {"csrf_token": csrf, "container_name": "dockge", "docker_action": "restart"}),
                (f"/hosts/{hid}/proxmox/guest-action", {"csrf_token": csrf, "vmid": "100", "guest_type": "qemu", "guest_action": "reboot"}),
                (f"/hosts/{hid}/service/restart", {"csrf_token": csrf, "service_name": "docker"}),
                (f"/hosts/{hid}/self-update", {"csrf_token": csrf}),
            ):
                resp = await client.post(url, data=payload, headers=hdrs)
                assert resp.status_code == 200, f"{url} returned {resp.status_code}: {resp.text}"
                j = resp.json()
                assert j["ok"] is True and j["run_id"] == "live-modal-run-1" and j["host_id"] == hid

            # Validation error over AJAX returns 400 JSON instead of redirect
            bad = await client.post(
                f"/hosts/{hid}/docker/action",
                data={"csrf_token": csrf, "container_name": "bad;id", "docker_action": "restart"},
                headers=hdrs,
            )
            assert bad.status_code == 400 and bad.json()["ok"] is False


@pytest.mark.asyncio
async def test_v030_docker_stack_updates_and_hardened_cleanup(tmp_path: Path) -> None:
    """#74, #75: Docker Compose stack updates (with self-Lux skip) and hardened Linux/Docker/kernel cleanup."""
    from lux.collectors.ingest import ingest_host_inventory
    from lux.db.models import AppSetting, JobTemplate
    from lux.runners.maintenance import build_docker_update_script, build_linux_cleanup_script
    from lux.web.deps import ensure_starter_templates

    # #74: Unit-verify Docker stack update script generator
    all_script = build_docker_update_script(skip_self_lux=True, ignore_buildable=True, remove_orphans=True)
    assert "SKIP_SELF_LUX='1'" in all_script
    assert "TARGET_STACK=''" in all_script
    assert "--ignore-buildable" in all_script
    assert "--remove-orphans" in all_script
    assert "Skipping Lux's own stack" in all_script
    assert "docker compose ls --all" in all_script or "$DOCKER_CMD compose ls --all" in all_script
    assert "com.docker.compose.project.config_files" in all_script

    one_script = build_docker_update_script(stack_name="dockge", skip_self_lux=True, prune_dangling_after=True)
    assert "TARGET_STACK='dockge'" in one_script
    assert "SKIP_SELF_LUX='0'" in one_script  # Explicit single-stack target is never auto-skipped
    assert "PRUNE_DANGLING='1'" in one_script

    with pytest.raises(ValueError):
        build_docker_update_script(stack_name="bad;rm -rf /")

    # #75: Unit-verify hardened Linux cleanup script guardrails
    safe_cleanup = build_linux_cleanup_script()
    assert "sudo -n bash -s <<'LUX_HARDENED_CLEANUP_EOF'" in safe_cleanup
    assert "DEBIAN_FRONTEND=noninteractive" in safe_cleanup
    assert "PATH=\"$PATH:/usr/sbin:/sbin:/usr/local/sbin\"" in safe_cleanup
    assert "DO_DOCKER_PRUNE='1'" in safe_cleanup
    assert "CLEANUP_DOCKER_A='0'" in safe_cleanup
    assert "CLEANUP_DOCKER_VOLUMES='0'" in safe_cleanup
    assert "CURRENT_IS_PROTECTED=false" in safe_cleanup
    assert 'grep -vF "$CURRENT_KERNEL"' in safe_cleanup
    assert "running kernel appeared in purge list" in safe_cleanup
    assert "apt-mark manual" in safe_cleanup
    assert "proxmox-boot-tool refresh" in safe_cleanup
    assert "update-grub" in safe_cleanup
    assert "JOURNAL_MAX_SIZE='300M'" in safe_cleanup
    assert "JOURNAL_MAX_AGE='21d'" in safe_cleanup
    assert "CLEANUP SUMMARY REPORT" in safe_cleanup

    aggressive_cleanup = build_linux_cleanup_script(
        docker_prune=True,
        docker_prune_all=True,
        docker_prune_volumes=True,
        kernel_cleanup=False,
        journal_vacuum=True,
        journal_max_size="bad;id",
        journal_max_age="bad;id",
        use_sudo=False,
    )
    assert "sudo -n bash" not in aggressive_cleanup
    assert "CLEANUP_DOCKER_A='1'" in aggressive_cleanup
    assert "CLEANUP_DOCKER_VOLUMES='1'" in aggressive_cleanup
    assert "DO_KERNEL_CLEANUP='0'" in aggressive_cleanup
    assert "JOURNAL_MAX_SIZE='300M'" in aggressive_cleanup  # Sanitized fallback
    assert "JOURNAL_MAX_AGE='21d'" in aggressive_cleanup

    async with _make_client(tmp_path) as (client, app):
        await _login(client)

        # Starter templates seeded on startup (including both new v0.3.0 templates)
        async with app.state.runtime.session_factory() as session:
            tpl_names = {n for (n,) in (await session.execute(select(JobTemplate.name))).all()}
            assert "Update Docker Compose Stacks" in tpl_names
            assert "Hardened Linux & Kernel Cleanup" in tpl_names

            # Simulate upgrading an older DB that had starter_templates_seeded=true but no v030 marker
            v030_tpls = (
                await session.execute(
                    select(JobTemplate).where(
                        JobTemplate.name.in_(("Update Docker Compose Stacks", "Hardened Linux & Kernel Cleanup"))
                    )
                )
            ).scalars().all()
            for t in v030_tpls:
                await session.delete(t)
            m = await session.get(AppSetting, "starter_templates_v030_seeded")
            if m:
                await session.delete(m)
            await session.commit()
            await ensure_starter_templates(session)
            tpl_names_after = {n for (n,) in (await session.execute(select(JobTemplate.name))).all()}
            assert "Update Docker Compose Stacks" in tpl_names_after
            assert "Hardened Linux & Kernel Cleanup" in tpl_names_after

        # Jobs page exposes docker_update and system_cleanup in filters, templates, and ad-hoc
        jobs_pg = await client.get("/jobs")
        assert jobs_pg.status_code == 200
        assert 'value="docker_update"' in jobs_pg.text
        assert 'value="system_cleanup"' in jobs_pg.text
        assert "Update Docker Compose Stacks" in jobs_pg.text
        assert "Hardened Linux &amp; Kernel Cleanup" in jobs_pg.text
        csrf = _extract_csrf(jobs_pg.text)

        # Add a Linux Docker host and a Windows host
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "dock-01", "address": "192.0.2.91", "os_family": "linux", "server_type": "docker"},
        )
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "win-01", "address": "192.0.2.92", "os_family": "windows", "server_type": "workstation"},
        )
        async with app.state.runtime.session_factory() as session:
            dh = (await session.execute(select(Host).where(Host.hostname == "dock-01"))).scalar_one()
            wh = (await session.execute(select(Host).where(Host.hostname == "win-01"))).scalar_one()
            dh_id, wh_id = dh.id, wh.id
            await ingest_host_inventory(
                session,
                dh,
                {
                    "os_family": "linux",
                    "facts": [
                        {
                            "probe_slug": "docker",
                            "summary_badge": "Docker (2/2 up · 2 stacks)",
                            "status": "ok",
                            "data": {
                                "version": "27.5.1",
                                "dockge": True,
                                "stacks": [
                                    {"name": "dockge", "status": "running(1)", "running": 1, "total": 1},
                                    {"name": "caddy", "status": "running(1)", "running": 1, "total": 1},
                                ],
                                "containers": [
                                    {"name": "dockge", "image": "louislam/dockge:1", "state": "running", "status": "Up 2d", "stack": "dockge"},
                                    {"name": "caddy", "image": "caddy:2", "state": "running", "status": "Up 2d", "stack": "caddy"},
                                ],
                            },
                        }
                    ],
                },
            )
            await session.commit()

        # Host Detail renders Update All Stacks, per-stack Update, and Run Cleanup modal for Linux Docker host
        detail = await client.get(f"/hosts/{dh_id}")
        assert detail.status_code == 200
        assert "Update All Stacks" in detail.text
        assert f'/hosts/{dh_id}/docker/update-stack' in detail.text
        assert "Run Cleanup..." in detail.text
        assert 'id="host-cleanup-modal"' in detail.text
        assert f'/hosts/{dh_id}/cleanup' in detail.text

        started: list[dict] = []

        async def _fake_start(**kwargs):
            started.append(kwargs)
            return "maint-run-300"

        hdrs = {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}
        with patch.object(app.state.runtime.orchestrator, "create_and_start_run", side_effect=_fake_start):
            # Update all stacks returns live modal JSON and skips Lux stack
            r_all = await client.post(
                f"/hosts/{dh_id}/docker/update-stack",
                data={"csrf_token": csrf, "stack_name": ""},
                headers=hdrs,
            )
            assert r_all.status_code == 200 and r_all.json()["ok"] is True
            assert started[-1]["job_type"] == "docker_update"
            assert started[-1]["config"]["stack_name"] == ""
            assert started[-1]["config"]["skip_self_lux"] is True

            # Update single stack targets exact stack
            r_one = await client.post(
                f"/hosts/{dh_id}/docker/update-stack",
                data={"csrf_token": csrf, "stack_name": "caddy"},
                headers=hdrs,
            )
            assert r_one.status_code == 200 and r_one.json()["ok"] is True
            assert started[-1]["config"]["stack_name"] == "caddy"
            assert started[-1]["config"]["skip_self_lux"] is False

            # Unsafe stack name rejected
            r_bad_st = await client.post(
                f"/hosts/{dh_id}/docker/update-stack",
                data={"csrf_token": csrf, "stack_name": "caddy;id"},
                headers=hdrs,
            )
            assert r_bad_st.status_code == 400 and r_bad_st.json()["ok"] is False

            # Hardened cleanup with safe defaults
            r_clean = await client.post(
                f"/hosts/{dh_id}/cleanup",
                data={"csrf_token": csrf, "docker_prune": "1", "kernel_cleanup": "1", "journal_vacuum": "1"},
                headers=hdrs,
            )
            assert r_clean.status_code == 200 and r_clean.json()["ok"] is True
            assert started[-1]["job_type"] == "system_cleanup"
            assert started[-1]["config"]["docker_prune"] is True
            assert started[-1]["config"]["docker_prune_all"] is False
            assert started[-1]["config"]["docker_prune_volumes"] is False
            assert started[-1]["config"]["kernel_cleanup"] is True
            assert started[-1]["config"]["journal_vacuum"] is True

            # Reject empty cleanup selection & reject Windows host
            r_empty = await client.post(
                f"/hosts/{dh_id}/cleanup",
                data={"csrf_token": csrf},
                headers=hdrs,
            )
            assert r_empty.status_code == 400 and r_empty.json()["ok"] is False

            r_win = await client.post(
                f"/hosts/{wh_id}/cleanup",
                data={"csrf_token": csrf, "kernel_cleanup": "1"},
                headers=hdrs,
            )
            assert r_win.status_code == 400 and r_win.json()["ok"] is False


@pytest.mark.asyncio
async def test_v031_customizable_asset_columns_and_client_offboarding(tmp_path: Path) -> None:
    """#76, #77: Customizable Asset Inventory columns (add/remove/reorder) and client offboarding + undo commands."""
    from lux.db.models import AgentEnrollment
    from lux.runners.offboard import (
        build_agent_uninstall_linux,
        build_agent_uninstall_windows,
        build_linux_offboard_command,
        build_windows_offboard_command,
    )

    pub_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOffboardKey lux-agent@lux"

    # #77: Unit-verify Linux offboard builder + protected root guard
    lnx_full = build_linux_offboard_command(
        public_key=pub_key,
        username="lux-agent",
        service_name="lux-agent",
        remove_ssh_key=True,
        remove_sudoers=True,
        remove_user=True,
        remove_agent=True,
        remove_openssh=True,
        use_sudo=True,
    )
    assert lnx_full.startswith("sudo sh -c ")
    assert "authorized_keys" in lnx_full and "/etc/sudoers.d/$U" in lnx_full
    assert "userdel -r" in lnx_full and "openssh-server" in lnx_full and 'systemctl disable --now "$SVC"' in lnx_full

    lnx_root_guard = build_linux_offboard_command(
        public_key=pub_key,
        username="root",
        remove_ssh_key=True,
        remove_sudoers=True,
        remove_user=True,
        use_sudo=False,
    )
    assert lnx_root_guard.startswith("sh -c ")
    assert "userdel" not in lnx_root_guard
    assert "/etc/sudoers.d/" not in lnx_root_guard

    lnx_detached = build_linux_offboard_command(
        public_key=pub_key,
        username="lux-agent",
        remove_agent=True,
        detached=True,
    )
    assert "LUX_OFFBOARD_SCHEDULED=true" in lnx_detached and "nohup " in lnx_detached

    # #77: Unit-verify Windows offboard builder + protected Administrator guard
    win_full = build_windows_offboard_command(
        public_key=pub_key,
        username="lux-agent",
        service_name="lux-agent",
        remove_ssh_key=True,
        remove_firewall_rule=True,
        remove_user=True,
        remove_agent=True,
        remove_openssh=True,
    )
    assert "administrators_authorized_keys" in win_full
    assert "Remove-NetFirewallRule -Name 'Lux-OpenSSH-In'" in win_full
    assert "Remove-LocalUser" in win_full
    assert "OpenSSH.Server~~~~0.0.1.0" in win_full
    assert "uninstall --service-name" in win_full

    win_admin_guard = build_windows_offboard_command(
        public_key=pub_key,
        username="Administrator",
        remove_user=True,
    )
    assert "Remove-LocalUser" not in win_admin_guard

    win_detached = build_windows_offboard_command(remove_agent=True, detached=True)
    assert "LUX_OFFBOARD_SCHEDULED=true" in win_detached and "Start-Process" in win_detached

    assert "uninstall --service-name" in build_agent_uninstall_windows("lux-agent")
    assert 'systemctl disable --now "$SVC"' in build_agent_uninstall_linux("lux-agent", use_sudo=False)

    async with _make_client(tmp_path) as (client, app):
        await _login(client)

        # Generate an SSH key + enrollment token so Settings & Host Detail resolve them
        creds_pg = await client.get("/settings?tab=credentials")
        csrf = _extract_csrf(creds_pg.text)
        await client.post(
            "/settings/credentials/generate-ssh",
            data={"csrf_token": csrf, "name": "fleet-key", "username": "lux-agent"},
        )
        await client.post(
            "/agents/enrollments/create",
            data={"csrf_token": csrf, "label": "Workstations", "expires_hours": "24"},
        )

        # Settings -> Credentials & Agents renders SSH Undo and Agent Uninstall commands
        creds_after = await client.get("/settings?tab=credentials")
        assert creds_after.status_code == 200
        assert "Remove / Undo Onboarding Commands" in creds_after.text
        assert "Uninstall / Remove Compiled Agent Commands" in creds_after.text
        assert "agent-uninst-win" in creds_after.text and "agent-uninst-lnx" in creds_after.text

        async with app.state.runtime.session_factory() as session:
            enr = (await session.execute(select(AgentEnrollment).where(AgentEnrollment.label == "Workstations"))).scalar_one()
            enr_id = enr.id
        enr_json = (await client.get(f"/agents/enrollments/{enr_id}/commands")).json()
        assert "win_uninstall" in enr_json and "linux_uninstall" in enr_json and "linux_uninstall_nosudo" in enr_json

        # Add a Linux host with rich metadata and verify customizable Asset Inventory columns (#76)
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "col-srv-01", "address": "192.0.2.77", "os_family": "linux", "server_type": "docker"},
        )
        async with app.state.runtime.session_factory() as session:
            h = (await session.execute(select(Host).where(Host.hostname == "col-srv-01"))).scalar_one()
            h.owner = "PlatformOps"
            h.location = "Rack-B"
            h.serial_number = "SN-998877"
            h.warranty_expires = "2028-12-31"
            await session.commit()
            hid = h.id

        # Default /assets page exposes Columns button + modal with Core Fields & All Fields
        assets_def = await client.get("/assets")
        assert assets_def.status_code == 200
        assert "Customize Asset Inventory Columns" in assets_def.text
        assert "Core Fields" in assets_def.text and "All Fields" in assets_def.text
        assert "Columns (5)" in assets_def.text

        # Reorder and add custom columns (owner, ip, serial, disk) and verify exact order in rendered HTML
        r_cols = await client.post(
            "/assets/columns",
            data={"csrf_token": csrf, "columns": "owner,ip,serial,disk,bogus_col"},
            headers={"Accept": "application/json"},
        )
        assert r_cols.status_code == 200
        assert r_cols.json()["columns"] == ["owner", "ip", "serial", "disk"]

        assets_custom = await client.get("/assets")
        assert "Columns (4)" in assets_custom.text
        assert "PlatformOps" in assets_custom.text and "SN-998877" in assets_custom.text
        assert assets_custom.text.index('data-label="Owner"') < assets_custom.text.index('data-label="IP Address"')
        assert assets_custom.text.index('data-label="IP Address"') < assets_custom.text.index('data-label="Serial"')
        assert 'data-label="Updates"' not in assets_custom.text

        # Reset columns back to defaults
        r_reset = await client.post(
            "/assets/columns",
            data={"csrf_token": csrf, "reset": "1"},
            headers={"Accept": "application/json"},
        )
        assert r_reset.status_code == 200
        assert r_reset.json()["columns"] == ["site", "os", "updates", "facts", "disk"]

        # #77: Host Detail renders Offboard & Remove modal and preview/execute endpoints work
        detail = await client.get(f"/hosts/{hid}")
        assert detail.status_code == 200
        assert "Offboard &amp; Remove Client..." in detail.text
        assert 'id="host-offboard-modal"' in detail.text

        prev = await client.post(
            f"/hosts/{hid}/offboard/preview",
            data={
                "csrf_token": csrf,
                "remove_ssh_key": "1",
                "remove_sudoers": "1",
                "remove_user": "1",
                "remove_openssh": "1",
                "use_sudo": "0",
                "target_user": "lux-agent",
            },
        )
        assert prev.status_code == 200
        pj = prev.json()
        assert pj["ok"] is True and pj["is_protected_user"] is False
        assert pj["command"].startswith("sh -c ")
        assert "userdel -r" in pj["command"] and "openssh-server" in pj["command"]

        # Preview with root flags is_protected_user=True and excludes userdel
        prev_root = await client.post(
            f"/hosts/{hid}/offboard/preview",
            data={"csrf_token": csrf, "remove_user": "1", "target_user": "root"},
        )
        assert prev_root.json()["is_protected_user"] is True
        assert "userdel" not in prev_root.json()["command"]

        started: list[dict] = []

        async def _fake_start(**kwargs):
            started.append(kwargs)
            return "offboard-run-77"

        hdrs = {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}
        with patch.object(app.state.runtime.orchestrator, "create_and_start_run", side_effect=_fake_start):
            r_off = await client.post(
                f"/hosts/{hid}/offboard",
                data={
                    "csrf_token": csrf,
                    "remove_ssh_key": "1",
                    "remove_sudoers": "1",
                    "remove_user": "1",
                    "delete_from_lux": "1",
                    "target_user": "lux-agent",
                },
                headers=hdrs,
            )
            assert r_off.status_code == 200
            oj = r_off.json()
            assert oj["ok"] is True and oj["run_id"] == "offboard-run-77"
            assert oj["redirect_after"].startswith("/assets")
            assert started[-1]["job_type"] == "offboard"
            assert started[-1]["config"]["delete_host_on_success"] is True
            assert "LUX_OFFBOARD_SCHEDULED=true" in started[-1]["config"]["script"]

            # Delete-only (zero remote checkboxes + delete_from_lux=1) removes host directly
            r_del_only = await client.post(
                f"/hosts/{hid}/offboard",
                data={"csrf_token": csrf, "delete_from_lux": "1"},
                headers=hdrs,
            )
            assert r_del_only.status_code == 200 and r_del_only.json()["deleted_only"] is True
        async with app.state.runtime.session_factory() as session:
            assert await session.get(Host, hid) is None


@pytest.mark.asyncio
async def test_v032_deep_audit_fixes_and_revoked_enrollment_removal(tmp_path: Path) -> None:
    """#78–#83: Revoked enrollment deletion + RBAC, rollback MissingGreenlet, SSE replay, offboard cgroup/sudo, API allowlist, shell & UI fixes."""
    import asyncio

    from lux.collectors.linux import LINUX_INVENTORY_SH
    from lux.db.models import AgentEnrollment, ApiToken, JobRun
    from lux.runners.maintenance import build_docker_update_script, build_linux_cleanup_script
    from lux.runners.offboard import build_linux_offboard_command
    from lux.runners.orchestrator import _build_reboot_script
    from lux.security.auth import generate_prefixed_token
    from lux.web.router_fleet import _safe_next_url

    # #80: Linux detached offboard escapes systemd cgroup + removes files before stopping service + blocks reserved service names
    off_det = build_linux_offboard_command(
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@lux",
        username="lux-agent",
        service_name="ssh",  # Reserved OS dir must fall back to lux-agent!
        remove_agent=True,
        detached=True,
    )
    assert "systemd-run --quiet --no-block --scope" in off_det
    assert " lux-agent " in off_det and " ssh " not in off_det

    off_rem = build_linux_offboard_command(
        public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@lux",
        username="root",
        remove_ssh_key=True,
        use_sudo=True,
        detached=False,
        non_interactive=True,
    )
    assert 'SUDO="sudo -n "' in off_rem and 'if [ "$(id -u)" -eq 0 ]; then SUDO=""; fi' in off_rem

    # #82: Shell fixes — docker compose --format json, rc kernel filter, awk &&, reboot PATH & precheck
    dk_script = build_docker_update_script()
    assert "--format json" in dk_script and "--format '{{.Name}}" not in dk_script
    cl_script = build_linux_cleanup_script()
    assert "install ok installed" in cl_script
    assert 'gsub(/\\\\/,"&&"' in LINUX_INVENTORY_SH
    assert 'ENVIRON["DVER_ENV"]' in LINUX_INVENTORY_SH and 'ENVIRON["PVER_ENV"]' in LINUX_INVENTORY_SH
    reb_script = _build_reboot_script("linux", use_sudo=True)
    assert ":/usr/sbin:/sbin:/usr/local/sbin" in reb_script and "sudo -n true" in reb_script

    # #81: Hardened next_url helper rejects backslash redirects
    assert _safe_next_url("/\\evil.com", "/assets") == "/assets"
    assert _safe_next_url("//evil.com", "/assets") == "/assets"
    assert _safe_next_url("/assets?tab=1", "/assets") == "/assets?tab=1"

    async with _make_client(tmp_path) as (client, app):
        await _login(client)

        # #78: Create enrollment token (with 0 => unlimited/never), refuse delete while active, revoke, then delete
        creds_pg = await client.get("/settings?tab=credentials")
        csrf = _extract_csrf(creds_pg.text)
        await client.post(
            "/agents/enrollments/create",
            data={"csrf_token": csrf, "label": "TempToken", "expires_hours": "0", "max_uses": "0"},
        )
        async with app.state.runtime.session_factory() as session:
            enr = (await session.execute(select(AgentEnrollment).where(AgentEnrollment.label == "TempToken"))).scalar_one()
            assert enr.expires_at is None and enr.max_uses is None
            enr_id = enr.id

        # Cannot delete while active
        r_del_active = await client.post(f"/agents/enrollments/{enr_id}/delete", data={"csrf_token": csrf})
        assert r_del_active.status_code == 303 and "err=" in r_del_active.headers["location"]

        # Revoke -> Settings renders Remove button -> Delete succeeds
        r_rev = await client.post(f"/agents/enrollments/{enr_id}/revoke", data={"csrf_token": csrf})
        assert r_rev.status_code == 303
        creds_rev = await client.get("/settings?tab=credentials")
        assert f'/agents/enrollments/{enr_id}/delete' in creds_rev.text

        r_del = await client.post(f"/agents/enrollments/{enr_id}/delete", data={"csrf_token": csrf})
        assert r_del.status_code == 303 and "ok=" in r_del.headers["location"]
        async with app.state.runtime.session_factory() as session:
            assert await session.get(AgentEnrollment, enr_id) is None

        # #79: MissingGreenlet regression & SSE replay on already-finished run
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "fail-host", "address": "192.0.2.199", "os_family": "linux"},
        )
        async with app.state.runtime.session_factory() as session:
            fh = (await session.execute(select(Host).where(Host.hostname == "fail-host"))).scalar_one()
            fh_id = fh.id

        # Force an SSH failure (no credential configured) — must NOT crash with MissingGreenlet and must finalize cleanly
        run_id = await app.state.runtime.orchestrator.create_and_start_run(
            host_ids=[fh_id], job_type="script", job_name="Fail Check", config={"script": "hostname"}
        )
        for _ in range(40):
            async with app.state.runtime.session_factory() as session:
                jr = await session.get(JobRun, run_id)
                if jr and jr.status in ("succeeded", "failed", "partial"):
                    break
            await asyncio.sleep(0.05)
        async with app.state.runtime.session_factory() as session:
            jr = await session.get(JobRun, run_id)
            assert jr is not None and jr.status == "failed"

        # Subscribing to an already-finished run replays host_finished & run_finished immediately without hanging
        events = []
        async for chunk in app.state.runtime.orchestrator.subscribe(run_id):
            events.append(chunk)
        joined = "".join(events)
        assert "event: host_finished" in joined and "event: run_finished" in joined

        # #81: API /api/v1/jobs/run blocks offboard job_type
        raw_tok, prefix, tok_hash = generate_prefixed_token("lux_api")
        async with app.state.runtime.session_factory() as session:
            session.add(ApiToken(name="ci", token_prefix=prefix, token_hash=tok_hash, scopes=["fleet:read", "fleet:run"]))
            await session.commit()
        r_api_bad = await client.post(
            "/api/v1/jobs/run",
            headers={"Authorization": f"Bearer {raw_tok}"},
            json={"job_type": "offboard", "host_ids": [fh_id], "config": {"delete_host_on_success": True}},
        )
        assert r_api_bad.status_code == 400

        # #83: Windows quick snippet uses data-snippet (no broken \" in onclick) & unauthenticated AJAX returns 401 JSON
        await client.post(
            "/hosts/add",
            data={"csrf_token": csrf, "hostname": "win-snip", "address": "192.0.2.198", "os_family": "windows"},
        )
        async with app.state.runtime.session_factory() as session:
            wh = (await session.execute(select(Host).where(Host.hostname == "win-snip"))).scalar_one()
            wh_id = wh.id
        wdetail = await client.get(f"/hosts/{wh_id}")
        assert 'data-snippet="Get-Service | Where-Object {$_.StartType -eq \'Automatic\'' in wdetail.text
        assert "const _LUX_HOST_NAME =" in wdetail.text

        # Unauthenticated AJAX host action returns 401 JSON instead of HTML 303 redirect
        client.cookies.clear()
        r_unauth = await client.post(
            f"/hosts/{wh_id}/scan",
            data={"csrf_token": csrf},
            headers={"Accept": "application/json"},
        )
        assert r_unauth.status_code == 401 and r_unauth.json()["ok"] is False


@pytest.mark.asyncio
async def test_v033_phase1_security_and_bug_fixes(tmp_path: Path) -> None:
    """#84-#88: Phase 1 confirmed bugs, SSO/key/OpenAPI hardening, staging/TOFU/agent scoping, RBAC/CSV/SSRF."""
    import hashlib

    from lux.db.models import AgentEnrollment, Artifact, Credential, Network
    from lux.runners.patch_chain import build_package_install_command
    from lux.security.auth import LoginRateLimiter, generate_prefixed_token
    from lux.transport.ssh_client import resolve_host_credential

    # --- #84: CSS meter-fill, patch_chain MSI /qn retention & root-aware SUDO ---
    css_path = Path(__file__).resolve().parents[2] / "src" / "lux" / "web" / "static" / "lux.css"
    css_text = css_path.read_text(encoding="utf-8")
    assert re.search(r"\.meter-fill\s*\{[^}]*display:\s*block", css_text), ".meter-fill must have display: block"

    msi_cmd = build_package_install_command(
        os_family="windows",
        remote_path=r"C:\Program Files\Lux\stage\app.msi",
        kind="msi",
        install_args="ALLUSERS=1",
    )
    assert "'/qn'" in msi_cmd and "'/norestart'" in msi_cmd and "'ALLUSERS=1'" in msi_cmd

    deb_cmd = build_package_install_command(
        os_family="linux",
        remote_path="/var/lib/lux-agent/stage/pkg.deb",
        kind="deb",
    )
    assert "id -u" in deb_cmd and "${SUDO}" in deb_cmd

    # --- #86: Windows trampoline path uses ACL-locked C:\Program Files\Lux\runs & owner check ---
    win_script = build_windows_update_script(run_id="run-sec-1")
    assert r"C:\Program Files\Lux\runs" in win_script
    assert "S-1-5-18" in win_script and "S-1-5-32-544" in win_script
    assert r"C:\ProgramData\Lux" not in win_script

    # --- #88: Bounded (ip, username) rate limiter & SSRF edge-case IP blocking ---
    limiter = LoginRateLimiter(max_free_attempts=2, base_lock_seconds=15.0, max_entries=3)
    limiter.record_failure("10.0.0.1", "alice")
    limiter.record_failure("10.0.0.1", "alice")
    assert limiter.check_retry_after("10.0.0.1", "alice") > 0
    assert limiter.check_retry_after("10.0.0.1", "bob") == 0  # scoped per (ip, username)
    limiter.record_failure("10.0.0.2", "c")
    limiter.record_failure("10.0.0.3", "d")
    limiter.record_failure("10.0.0.4", "e")
    assert len(limiter._records) <= 3  # bounded memory

    for ssrf_url in (
        "http://2852039166/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://0.0.0.0/",
    ):
        with pytest.raises(ValueError):
            sanitize_outbound_url(ssrf_url)

    # --- #85: Default random admin password, master_key_file, OpenAPI disabled, fail-closed SSO ---
    key_file = tmp_path / "lux.master.key"
    key_file.write_text(generate_master_key() + "\n", encoding="utf-8")
    async with _make_client(
        tmp_path / "hardened",
        admin_password="",
        master_key="",
        master_key_file=str(key_file),
        trusted_auth_header="X-Remote-User",
        trusted_proxy_cidrs="",  # empty -> fail closed!
    ) as (h_client, h_app):
        assert h_app.state.runtime.master_key_on_data_volume is False
        # OpenAPI / Swagger disabled by default
        assert (await h_client.get("/docs")).status_code == 404
        assert (await h_client.get("/openapi.json")).status_code == 404
        # Empty admin_password does NOT fall back to "admin"
        r_def = await _login(h_client, "admin", "admin")
        assert r_def.status_code == 303 and "err=" in r_def.headers["location"]
        # SSO header rejected when trusted_proxy_cidrs is empty (fail-closed)
        r_spoof = await h_client.get("/", headers={"X-Remote-User": "admin"})
        assert r_spoof.status_code == 303 and r_spoof.headers["location"] == "/login"
        async with h_app.state.runtime.session_factory() as session:
            flag = await session.get(AppSetting, "admin_password_needs_change")
            assert flag is not None and flag.value == "true"

    # SSO with proxy CIDR + shared secret + allow_sso_auto_viewer=False
    async with _make_client(
        tmp_path / "sso_secret",
        trusted_auth_header="X-Remote-User",
        trusted_proxy_cidrs="127.0.0.1/32",
        trusted_auth_secret="proxy-shared-s3cr3t",
        allow_sso_auto_viewer=False,
    ) as (s_client, _s_app):
        # Missing or wrong proxy secret -> rejected
        r_no_sec = await s_client.get("/", headers={"X-Remote-User": "admin"})
        assert r_no_sec.status_code == 303
        r_bad_sec = await s_client.get("/", headers={"X-Remote-User": "admin", "X-Lux-Proxy-Secret": "wrong"})
        assert r_bad_sec.status_code == 303
        # Unknown user denied when allow_sso_auto_viewer=False
        r_unk = await s_client.get(
            "/", headers={"X-Remote-User": "stranger", "X-Lux-Proxy-Secret": "proxy-shared-s3cr3t"}
        )
        assert r_unk.status_code == 303
        # Known admin with valid proxy secret succeeds
        r_ok = await s_client.get(
            "/settings", headers={"X-Remote-User": "admin", "X-Lux-Proxy-Secret": "proxy-shared-s3cr3t"}
        )
        assert r_ok.status_code == 200

    # --- Main app tests covering #84, #86, #87, #88 ---
    async with _make_client(tmp_path / "main") as (client, app):
        await _login(client)
        csrf = _extract_csrf((await client.get("/")).text)

        # #84: Uploading the same artifact 3 times deduplicates & preserves file on disk without SQL error;
        # uploading 3 distinct payloads with the same filename preserves all 3 files without deleting earlier ones!
        payload = b"lux-artifact-dedup-test-bytes-12345"
        expected_sha = hashlib.sha256(payload).hexdigest()
        for i in range(3):
            r_up = await client.post(
                "/vault/upload",
                data={"csrf_token": csrf, "name": f"AgentPkg {i}", "version": "1.0", "os_family": "linux"},
                files={"file": ("pkg.deb", payload, "application/octet-stream")},
            )
            assert r_up.status_code == 303
            assert "ok=" in r_up.headers["location"]
        for i in range(2):
            r_up2 = await client.post(
                "/vault/upload",
                data={"csrf_token": csrf, "name": "SameNamePkg", "version": f"2.{i}", "os_family": "linux"},
                files={"file": ("pkg.deb", payload + f"-variant-{i}".encode(), "application/octet-stream")},
            )
            assert r_up2.status_code == 303
            assert "ok=" in r_up2.headers["location"]
        async with app.state.runtime.session_factory() as session:
            arts = list((await session.execute(select(Artifact).where(Artifact.sha256 == expected_sha))).scalars().all())
            assert len(arts) == 1
            art_id = arts[0].id
            all_arts = list((await session.execute(select(Artifact))).scalars().all())
            assert len(all_arts) == 3
            for a in all_arts:
                assert (app.state.runtime.settings.vault_dir / a.rel_path).is_file()

        # #86: No cross-OS or first-credential spraying in resolve_host_credential; Network.jump_host_key column exists
        async with app.state.runtime.session_factory() as session:
            win_cred = Credential(
                name="win-default",
                kind="ssh_password",
                username="lux-win",
                encrypted_payload=b"dummy",
            )
            net = Network(name="dmz", cidrs=["192.0.2.0/24"], jump_host_key="ssh-ed25519 AAAAtest")
            lin_host = Host(hostname="lin-nocred", address="192.0.2.10", os_family="linux")
            session.add_all([win_cred, net, lin_host])
            await session.flush()
            session.add(AppSetting(key="default_windows_credential_id", value=win_cred.id))
            await session.commit()
            with pytest.raises(ValueError, match="No linux SSH credential"):
                await resolve_host_credential(session, app.state.runtime.vault, lin_host)

        # #84: Host with pending_updates_count > 0 but no snapshot details shows informative message instead of "Zero pending"
        async with app.state.runtime.session_factory() as session:
            fed_host = Host(
                hostname="spoke-box",
                address="192.0.2.20",
                os_family="linux",
                pending_updates_count=4,
            )
            session.add(fed_host)
            await session.commit()
            fed_id = fed_host.id
        fed_page = await client.get(f"/hosts/{fed_id}")
        assert fed_page.status_code == 200
        assert "4 pending update(s) reported." in fed_page.text
        assert "Zero pending updates recorded" not in fed_page.text

        # #87: Agent enrollment never hijacks an existing SSH host; artifact download requires active job authorization
        async with app.state.runtime.session_factory() as session:
            ssh_host = Host(hostname="corp-srv-01", address="192.0.2.30", os_family="linux", transport_mode="ssh")
            raw_enr, enr_pref, enr_hash = generate_prefixed_token("lux_enr")
            session.add(ssh_host)
            session.add(AgentEnrollment(label="TestEnr", token_prefix=enr_pref, token_hash=enr_hash))
            await session.commit()
            ssh_host_id = ssh_host.id

        r_enr = await client.post(
            "/api/v1/agent/enroll",
            json={
                "enrollment_token": raw_enr,
                "hostname": "corp-srv-01",
                "address": "192.0.2.30",
                "os_family": "linux",
                "agent_version": "0.3.3",
            },
        )
        assert r_enr.status_code == 200
        enr_data = r_enr.json()
        agent_host_id = enr_data["host_id"]
        agent_tok = enr_data["agent_token"]
        assert agent_host_id != ssh_host_id  # must NOT hijack existing SSH host!
        async with app.state.runtime.session_factory() as session:
            orig_ssh = await session.get(Host, ssh_host_id)
            assert orig_ssh is not None and orig_ssh.transport_mode == "ssh"

        # Unauthorized agent artifact download -> 403
        r_dl_deny = await client.get(
            f"/api/v1/agent/artifacts/{art_id}",
            headers={"Authorization": f"Bearer {agent_tok}"},
        )
        assert r_dl_deny.status_code == 403

        # Authorized via active job -> 200
        from lux.transport.agent_hub import PendingAgentJob

        gw = app.state.runtime.agent_gateway
        await gw.dispatch_job(
            PendingAgentJob(
                result_id="res-art-1",
                run_id="run-art-1",
                host_id=agent_host_id,
                payload={"job_type": "package", "artifact": {"id": art_id}},
            )
        )
        r_dl_ok = await client.get(
            f"/api/v1/agent/artifacts/{art_id}",
            headers={"Authorization": f"Bearer {agent_tok}"},
        )
        assert r_dl_ok.status_code == 200 and r_dl_ok.content == payload
        gw.clear_job("res-art-1")
        r_dl_revoked = await client.get(
            f"/api/v1/agent/artifacts/{art_id}",
            headers={"Authorization": f"Bearer {agent_tok}"},
        )
        assert r_dl_revoked.status_code == 403

        # #88: CSV formula neutralization
        async with app.state.runtime.session_factory() as session:
            session.add(Host(hostname="=CMD('calc')", address="192.0.2.40", os_family="linux"))
            await session.commit()
        csv_resp = await client.get("/hosts/export.csv")
        assert csv_resp.status_code == 200
        assert "'=CMD('calc')" in csv_resp.text

        # #88: Create operator, test self-service /account/password & admin-only /hosts/{id}/repin-key
        r_op = await client.post(
            "/settings/users/create",
            data={"csrf_token": csrf, "username": "op1", "role": "operator", "password": "OpOldPassword1!"},
        )
        assert r_op.status_code == 303

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as op_cli:
            assert (await _login(op_cli, "op1", "OpOldPassword1!")).status_code == 303
            op_csrf = _extract_csrf((await op_cli.get("/")).text)
            # Operator cannot repin SSH host keys (admin only)
            r_repin = await op_cli.post(f"/hosts/{ssh_host_id}/repin-key", data={"csrf_token": op_csrf})
            assert r_repin.status_code == 403
            # Wrong current password rejected on /account/password
            r_bad_pw = await op_cli.post(
                "/account/password",
                data={
                    "csrf_token": op_csrf,
                    "current_password": "WrongPassword!",
                    "new_password": "OpNewPassword2!",
                    "confirm_password": "OpNewPassword2!",
                },
            )
            assert r_bad_pw.status_code == 303 and "err=" in r_bad_pw.headers["location"]
            # Correct current password updates operator's own password
            r_good_pw = await op_cli.post(
                "/account/password",
                data={
                    "csrf_token": op_csrf,
                    "current_password": "OpOldPassword1!",
                    "new_password": "OpNewPassword2!",
                    "confirm_password": "OpNewPassword2!",
                },
            )
            assert r_good_pw.status_code == 303 and "ok=" in r_good_pw.headers["location"]
            # Refresh CSRF from the rotated session cookie issued on password change
            op_csrf2 = _extract_csrf((await op_cli.get("/")).text)
            # Logout bumps session_version so captured cookie is invalidated server-side!
            saved_cookie = op_cli.cookies.get("lux_session")
            assert saved_cookie
            r_out = await op_cli.post("/logout", data={"csrf_token": op_csrf2})
            assert r_out.status_code == 303
            op_cli.cookies.set("lux_session", saved_cookie)
            r_stale = await op_cli.get("/")
            assert r_stale.status_code == 303 and r_stale.headers["location"] == "/login"
            op_cli.cookies.clear()
            # New password works for operator
            assert (await _login(op_cli, "op1", "OpNewPassword2!")).status_code == 303


@pytest.mark.asyncio
async def test_v034_phase2_reliability_cancel_and_ux(tmp_path: Path) -> None:
    """#89-#93: Startup orphan recovery, federated pending_approval, approval snapshots, mid-run cancel & UX."""
    import asyncio
    from datetime import UTC, datetime

    from lux.db.models import ApiToken, HostRunResult, JobRun, PendingApproval
    from lux.security.auth import generate_prefixed_token

    # --- #89 (B1): Startup orphan recovery on existing SQLite DB ---
    db_dir = tmp_path / "orphan_db"
    async with _make_client(db_dir) as (_c1, app1):
        async with app1.state.runtime.session_factory() as session:
            h = Host(hostname="orphan-box", address="192.0.2.71", os_family="linux")
            session.add(h)
            await session.flush()
            jr = JobRun(job_name="Orphaned Patch", job_type="os_update", status="running", triggered_by="admin")
            session.add(jr)
            await session.flush()
            hr = HostRunResult(
                job_run_id=jr.id,
                host_id=h.id,
                hostname=h.hostname,
                transport_used="ssh",
                status="running",
            )
            session.add(hr)
            await session.commit()
            orphan_run_id = jr.id
            orphan_res_id = hr.id

    # Restart app against the same DB -> orphaned run recovered as interrupted, result failed!
    async with _make_client(db_dir) as (client, app):
        async with app.state.runtime.session_factory() as session:
            jr2 = await session.get(JobRun, orphan_run_id)
            hr2 = await session.get(HostRunResult, orphan_res_id)
            assert jr2 is not None and jr2.status == "interrupted" and jr2.finished_at is not None
            assert hr2 is not None and hr2.status == "failed" and "restarted" in (hr2.stderr_log or "").lower()

        await _login(client)
        csrf = _extract_csrf((await client.get("/")).text)

        # --- #89 (B6): cancel_canary without active gate does not leak into _canary_cancelled ---
        orch = app.state.runtime.orchestrator
        assert orch.cancel_canary("nonexistent-run") is False
        assert "nonexistent-run" not in orch._canary_cancelled

        # --- #89 (B8): Scheduler _spawn_isolated prevents duplicate concurrent task overlap ---
        sched = app.state.runtime.scheduler
        gate = asyncio.Event()

        async def _slow_bg() -> None:
            await gate.wait()

        assert sched._spawn_isolated("test_job", _slow_bg) is True
        assert sched._spawn_isolated("test_job", _slow_bg) is False
        gate.set()
        await asyncio.sleep(0.05)
        assert sched._spawn_isolated("test_job", _slow_bg) is True
        await sched.stop()

        # --- #89 (B2): Federated pending_approval recorded as pending_approval (NOT succeeded) ---
        async with app.state.runtime.session_factory() as session:
            inst = RemoteInstance(
                name="Spoke-West",
                slug="spoke-west",
                base_url="https://spoke.example.com",
                encrypted_token=app.state.runtime.vault.encrypt_json({"token": "tok"}, aad="instances:spoke"),
                status="online",
            )
            session.add(inst)
            await session.flush()
            fh = Host(
                hostname="west-web-01",
                address="192.0.2.72",
                os_family="linux",
                remote_instance_id=inst.id,
                remote_host_id="remote-h-1",
            )
            session.add(fh)
            await session.commit()
            fed_host_id = fh.id

        with patch(
            "lux.runners.orchestrator.trigger_remote_job",
            new=AsyncMock(return_value={"status": "pending_approval", "approval_id": "appr-west-1"}),
        ):
            fed_run_id = await orch.create_and_start_run(
                host_ids=[fed_host_id], job_type="os_update", job_name="Fed Update", config={}
            )
            for _ in range(40):
                async with app.state.runtime.session_factory() as session:
                    fr = await session.get(JobRun, fed_run_id)
                    if fr and fr.finished_at is not None:
                        break
                await asyncio.sleep(0.05)
        async with app.state.runtime.session_factory() as session:
            fr = await session.get(JobRun, fed_run_id)
            fres = (await session.execute(select(HostRunResult).where(HostRunResult.job_run_id == fed_run_id))).scalar_one()
            assert fr is not None and fr.status == "pending_approval"
            assert fres.status == "pending_approval" and fres.exit_code is None

        # --- #89 (B9): Approval snapshots exact template config and detects later template edits ---
        raw_tok, pref, tok_h = generate_prefixed_token("lux_api")
        async with app.state.runtime.session_factory() as session:
            lh = Host(
                hostname="app-srv-01",
                address="192.0.2.73",
                os_family="linux",
                tags=["critical"],
                pending_updates_count=3,
            )
            tpl = JobTemplate(
                name="SafeScript",
                job_type="script",
                os_filter="linux",
                config={"script": "echo ORIGINAL_SAFE"},
            )
            session.add_all(
                [
                    lh,
                    tpl,
                    ApiToken(
                        name="ai-bot",
                        token_prefix=pref,
                        token_hash=tok_h,
                        scopes=["fleet:read", "fleet:run"],
                        approval_scopes=["fleet:run"],
                    ),
                ]
            )
            await session.commit()
            lh_id = lh.id
            tpl_id = tpl.id

        r_req = await client.post(
            "/api/v1/jobs/run",
            headers={"Authorization": f"Bearer {raw_tok}"},
            json={"template_name": "SafeScript", "host_ids": [lh_id]},
        )
        assert r_req.status_code == 200 and r_req.json()["status"] == "pending_approval"
        appr_id = r_req.json()["approval_id"]

        # Mutate the template AFTER the approval was queued
        async with app.state.runtime.session_factory() as session:
            tpl_edit = await session.get(JobTemplate, tpl_id)
            assert tpl_edit is not None
            tpl_edit.config = {"script": "echo TAMPERED_LATER"}
            await session.commit()

        # Settings AI tab shows resolved hostname, Snapshot Locked badge & Template changed warning!
        ai_pg = await client.get("/settings?tab=ai")
        assert ai_pg.status_code == 200
        assert "app-srv-01" in ai_pg.text
        assert "Snapshot Locked" in ai_pg.text
        assert "Template changed or deleted since request" in ai_pg.text
        assert "Security &amp; Health" in ai_pg.text

        # Approving executes ORIGINAL_SAFE (NOT TAMPERED_LATER)!
        r_dec = await client.post(
            f"/settings/approvals/{appr_id}/decide",
            data={"csrf_token": csrf, "decision": "approve"},
        )
        assert r_dec.status_code == 303 and r_dec.headers["location"].startswith("/runs/")
        approved_run_id = r_dec.headers["location"].split("/runs/")[1]
        async with app.state.runtime.session_factory() as session:
            ar = await session.get(JobRun, approved_run_id)
            assert ar is not None
            assert (ar.config_snapshot or {}).get("script") == "echo ORIGINAL_SAFE"
            appr_row = await session.get(PendingApproval, appr_id)
            assert appr_row is not None and appr_row.status == "executed"

        # --- #90: Mid-run POST /runs/{id}/cancel cancels an active agent job cleanly ---
        async with app.state.runtime.session_factory() as session:
            ag_host = Host(
                hostname="agent-cancel-01",
                address="192.0.2.74",
                os_family="linux",
                transport_mode="agent",
                agent_online=True,
                agent_token_hash="dummy-hash-cancel",
            )
            session.add(ag_host)
            await session.commit()
            ag_host_id = ag_host.id

        cancel_run_id = await orch.create_and_start_run(
            host_ids=[ag_host_id],
            job_type="script",
            job_name="Long Agent Job",
            config={"script": "sleep 60", "timeout": 120},
        )
        # Wait until job is dispatched into agent_gateway
        for _ in range(40):
            if cancel_run_id in orch._active_agent_results and orch._active_agent_results[cancel_run_id]:
                break
            await asyncio.sleep(0.05)
        r_can = await client.post(f"/runs/{cancel_run_id}/cancel", data={"csrf_token": csrf})
        assert r_can.status_code == 303 and "ok=" in r_can.headers["location"]
        for _ in range(40):
            async with app.state.runtime.session_factory() as session:
                cr = await session.get(JobRun, cancel_run_id)
                if cr and cr.finished_at is not None:
                    break
            await asyncio.sleep(0.05)
        async with app.state.runtime.session_factory() as session:
            cr = await session.get(JobRun, cancel_run_id)
            assert cr is not None and cr.status == "cancelled"

        # --- #91, #92, #93: UI Action Safety, Run Console structured highlights & Dashboard/Host Detail ---
        assets_pg = await client.get("/assets")
        assert assets_pg.status_code == 200
        assert 'data-confirm="Install pending OS updates on app-srv-01?"' in assets_pg.text

        jobs_pg = await client.get("/jobs")
        assert jobs_pg.status_code == 200
        assert "preview-confirm-run" in jobs_pg.text
        assert "luxPreviewTemplate(" in jobs_pg.text

        host_pg = await client.get(f"/hosts/{lh_id}")
        assert host_pg.status_code == 200
        assert 'data-confirm-hostname="app-srv-01"' in host_pg.text
        assert "Last scanned" in host_pg.text
        assert "<h2 " in host_pg.text and "app-srv-01</h2>" in host_pg.text

        # Seed a completed os_update run with apt output -> verify structured highlight badge + summary strip
        now_t = datetime.now(UTC)
        async with app.state.runtime.session_factory() as session:
            upd_run = JobRun(
                job_name="Monthly Linux Patch",
                job_type="os_update",
                status="succeeded",
                triggered_by="admin",
                started_at=now_t,
                finished_at=now_t,
            )
            session.add(upd_run)
            await session.flush()
            session.add(
                HostRunResult(
                    job_run_id=upd_run.id,
                    host_id=lh_id,
                    hostname="app-srv-01",
                    transport_used="ssh",
                    status="succeeded",
                    exit_code=0,
                    stdout_log="4 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n",
                    started_at=now_t,
                    finished_at=now_t,
                )
            )
            await session.commit()
            upd_run_id = upd_run.id

        run_pg = await client.get(f"/runs/{upd_run_id}")
        assert run_pg.status_code == 200
        assert "run-summary-strip" in run_pg.text
        assert "4 upgraded, 1 installed" in run_pg.text

        # Dashboard shows guarded Patch Due Hosts button (since app-srv-01 has 3 pending updates)
        dash_pg = await client.get("/")
        assert dash_pg.status_code == 200
        assert "Patch Due Hosts" in dash_pg.text


@pytest.mark.asyncio
async def test_v035_phase3_inventory_federation_agent_audit_and_hostname_col(tmp_path: Path) -> None:
    """#94-#98: Snapshot dedup, APT staleness, federation wipe guard, discovery dedup, agent manifest/rotation, audit, clean Host Name."""
    import hashlib
    import json
    from datetime import UTC, datetime, timedelta

    from lux.branding.service import BrandingConfig
    from lux.collectors.ingest import ingest_host_inventory
    from lux.db.models import AgentEnrollment, AuditEvent, HostFact, InventorySnapshot, Network
    from lux.security.auth import generate_prefixed_token
    from lux.transport.agent_hub import build_agent_install_linux, build_agent_install_windows
    from lux.transport.discovery import (
        DiscoveredEndpoint,
        discover_network,
        expand_targets_with_meta,
    )

    async with _make_client(tmp_path / "p3") as (client, app):
        await _login(client)
        csrf = _extract_csrf((await client.get("/")).text)

        # --- #94 (B10 & B11): Snapshot deduplication & stale APT cache warning ---
        async with app.state.runtime.session_factory() as session:
            h = Host(
                hostname="DMZ-CH",
                address="192.0.2.80",
                os_family="linux",
                server_type="docker",
                domain_or_workgroup="debian",
            )
            session.add(h)
            await session.commit()
            hid = h.id

            base_inv = {
                "os_family": "linux",
                "os_version_summary": "Debian 13",
                "uptime_seconds": 1000,
                "os_info": {"caption": "Debian 13"},
                "hardware_info": {"ram_total_mb": 4096, "ram_free_mb": 2000, "disks": [{"mount": "/", "used_pct": 40}]},
                "security_info": {"firewall": "ufw: active"},
                "installed_software": [{"name": "curl", "version": "8.0"}],
                "pending_updates": [],
                "reboot_required": False,
                "apt_lists_age_hours": 72,
            }
            await ingest_host_inventory(session, h, base_inv)
            # Second identical check-in with only volatile ram_free_mb / uptime changed -> deduplicated!
            base_inv2 = dict(base_inv, uptime_seconds=4600, hardware_info={**base_inv["hardware_info"], "ram_free_mb": 1950})
            await ingest_host_inventory(session, h, base_inv2)
            snaps = (await session.execute(select(InventorySnapshot).where(InventorySnapshot.host_id == hid))).scalars().all()
            assert len(snaps) == 1
            apt_fact = (
                await session.execute(select(HostFact).where(HostFact.host_id == hid, HostFact.probe_slug == "apt_freshness"))
            ).scalar_one_or_none()
            assert apt_fact is not None and "APT cache stale (3d)" in apt_fact.summary_badge

            # Changing pending_updates creates a 2nd snapshot, and fresh apt_lists_age_hours clears stale warning!
            base_inv3 = dict(base_inv, pending_updates=[{"id": "openssl", "title": "openssl"}], apt_lists_age_hours=1)
            await ingest_host_inventory(session, h, base_inv3)
            snaps2 = (await session.execute(select(InventorySnapshot).where(InventorySnapshot.host_id == hid))).scalars().all()
            assert len(snaps2) == 2
            apt_fact2 = (
                await session.execute(select(HostFact).where(HostFact.host_id == hid, HostFact.probe_slug == "apt_freshness"))
            ).scalar_one_or_none()
            assert apt_fact2 is None

        # --- #95 (B13): Federation malformed item filtering, dedup & mass-wipe guard ---
        async with app.state.runtime.session_factory() as session:
            inst = RemoteInstance(name="Branch-East", slug="branch-east", base_url="https://east.example.com", status="online")
            session.add(inst)
            await session.commit()

            seed_hosts = [
                {"remote_host_id": f"rh-{i}", "hostname": f"east-{i}", "address": f"192.0.2.{10 + i}"}
                for i in range(6)
            ]
            # Include a duplicate remote_host_id and a malformed non-dict item
            count = await ingest_remote_snapshot(
                session,
                inst,
                {"version": "0.3.5", "hosts": [*seed_hosts, seed_hosts[0], "not-a-dict", None]},
            )
            assert count == 6
            # Empty snapshot must trigger mass-wipe guard and preserve all 6 mirrored hosts!
            await ingest_remote_snapshot(session, inst, {"version": "0.3.5", "hosts": []})
            mirrored = (
                await session.execute(select(Host).where(Host.remote_instance_id == inst.id))
            ).scalars().all()
            assert len(mirrored) == 6
            assert inst.last_error and "Mass-wipe guard" in inst.last_error

        # --- #95 (B14): Discovery truncation metadata & IP-only dedup with colliding PTR short names ---
        ips_cap, truncated = expand_targets_with_meta(["198.18.0.0/20"], max_hosts=1024)
        assert len(ips_cap) == 1024 and truncated is True
        ips_small, trunc_small = expand_targets_with_meta(["192.0.2.0/29"], max_hosts=1024)
        assert len(ips_small) == 6 and trunc_small is False

        async with app.state.runtime.session_factory() as session:
            net = Network(name="LabNet", cidrs=["192.0.2.0/24"])
            session.add(net)
            await session.commit()
            fake_eps = [
                DiscoveredEndpoint(ip="192.0.2.81", port=22, hostname="web", ssh_banner="OpenSSH_9.6", inferred_os="linux"),
                DiscoveredEndpoint(ip="192.0.2.82", port=22, hostname="web", ssh_banner="OpenSSH_9.6", inferred_os="linux"),
            ]
            with patch("lux.transport.discovery.scan_cidrs", new=AsyncMock(return_value=fake_eps)):
                added_eps = await discover_network(session, net)
            assert len(added_eps) == 2
            disc_hosts = (
                await session.execute(select(Host).where(Host.address.in_(("192.0.2.81", "192.0.2.82"))))
            ).scalars().all()
            assert len(disc_hosts) == 2
            assert {dh.hostname for dh in disc_hosts} == {"web", "web-192-0-2-82"}

        # --- #96 (S5 & B15): Binary manifest version, SHA-256 install one-liners & agent token rotation ---
        dl_dir = app.state.runtime.settings.downloads_dir
        dl_dir.mkdir(parents=True, exist_ok=True)
        win_bin = dl_dir / "lux-agent-windows-amd64.exe"
        lin_bin = dl_dir / "lux-agent-linux-amd64"
        win_bin.write_bytes(b"fake-win-agent-bytes")
        lin_bin.write_bytes(b"fake-lin-agent-bytes")
        win_sha = hashlib.sha256(b"fake-win-agent-bytes").hexdigest()
        lin_sha = hashlib.sha256(b"fake-lin-agent-bytes").hexdigest()
        (dl_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "version": "0.3.5-manifest",
                    "binaries": {
                        "lux-agent-windows-amd64.exe": {"sha256": win_sha},
                        "lux-agent-linux-amd64": {"sha256": lin_sha},
                    },
                }
            ),
            encoding="utf-8",
        )

        branding_cfg = BrandingConfig()
        win_http = build_agent_install_windows("http://lux.lan:8080", "tok123", branding_cfg, downloads_dir=dl_dir)
        assert win_sha in win_http and "--allow-insecure-http" in win_http
        lin_https = build_agent_install_linux("https://lux.example.com", "tok123", branding_cfg, downloads_dir=dl_dir)
        assert lin_sha in lin_https and "--allow-insecure-http" not in lin_https

        # Enroll an agent -> check /version uses manifest version -> rotate token -> old token 401, new token 200
        async with app.state.runtime.session_factory() as session:
            raw_enr, enr_pref, enr_h = generate_prefixed_token("lux_enr")
            session.add(AgentEnrollment(label="P3Enr", token_prefix=enr_pref, token_hash=enr_h))
            await session.commit()
        r_enr = await client.post(
            "/api/v1/agent/enroll",
            json={"enrollment_token": raw_enr, "hostname": "rot-agent-1", "os_family": "linux", "agent_version": "0.3.4"},
        )
        assert r_enr.status_code == 200
        old_tok = r_enr.json()["agent_token"]

        r_ver = await client.get(
            "/api/v1/agent/version?os_name=linux&arch=amd64",
            headers={"Authorization": f"Bearer {old_tok}"},
        )
        assert r_ver.status_code == 200
        assert r_ver.json()["version"] == "0.3.5-manifest"
        assert r_ver.json()["sha256"] == lin_sha

        r_rot = await client.post("/api/v1/agent/rotate-token", headers={"Authorization": f"Bearer {old_tok}"})
        assert r_rot.status_code == 200
        new_tok = r_rot.json()["agent_token"]
        assert new_tok != old_tok
        assert (await client.get("/api/v1/agent/version", headers={"Authorization": f"Bearer {old_tok}"})).status_code == 401
        assert (await client.get("/api/v1/agent/version", headers={"Authorization": f"Bearer {new_tok}"})).status_code == 200

        # --- #97: Expanded audit trail & independent audit retention ---
        r_scan = await client.post(
            f"/hosts/{hid}/scan",
            data={"csrf_token": csrf},
            headers={"Accept": "application/json"},
        )
        assert r_scan.status_code == 200
        r_exec = await client.post(
            f"/hosts/{hid}/exec",
            data={"csrf_token": csrf, "script": "uptime -p", "label": "Uptime Check"},
            headers={"Accept": "application/json"},
        )
        assert r_exec.status_code == 200
        async with app.state.runtime.session_factory() as session:
            audits = (await session.execute(select(AuditEvent).where(AuditEvent.target == "DMZ-CH"))).scalars().all()
            actions = {a.action for a in audits}
            assert "host_scan" in actions and "host_quick_exec" in actions
            exec_ev = next(a for a in audits if a.action == "host_quick_exec")
            assert "uptime -p" in exec_ev.summary

            # Insert a 120-day-old AuditEvent: survives 90-day retention_days because audit_retention_days=365!
            old_audit = AuditEvent(
                actor="admin",
                action="retention_check",
                target="DMZ-CH",
                timestamp=datetime.now(UTC) - timedelta(days=120),
            )
            session.add(old_audit)
            await session.commit()
            old_audit_id = old_audit.id
        await app.state.runtime.scheduler._prune_retention()
        async with app.state.runtime.session_factory() as session:
            assert await session.get(AuditEvent, old_audit_id) is not None

        # --- #98: Asset Inventory Host Name column shows clean hostname only (no server type badge or IP/domain subtext) ---
        assets_pg = await client.get("/assets")
        assert assets_pg.status_code == 200
        assert "Host Name" in assets_pg.text
        m_cell = re.search(r'<td class="cell-primary"[^>]*>(.*?)</td>', assets_pg.text, re.S)
        assert m_cell is not None
        primary_cell = m_cell.group(1)
        assert "DMZ-CH" in primary_cell
        assert "Docker Host" not in primary_cell
        assert "192.0.2.80" not in primary_cell
        assert "debian" not in primary_cell


@pytest.mark.asyncio
async def test_v036_docker_noise_suppression_ucs_bootstrap_and_public_url_fallback(tmp_path: Path) -> None:
    """v0.3.6: Suppress Docker errors on non-Docker servers, numeric UID:GID bootstrap, localhost public_url fallback."""
    from lux.collectors.ingest import ingest_host_inventory
    from lux.db.models import AgentEnrollment, HostFact
    from lux.transport.ssh_client import build_linux_openssh_bootstrap

    # Numeric UID:GID ownership in Linux SSH bootstrap works for AD/LDAP/UCS users whose group isn't $U
    cmd = build_linux_openssh_bootstrap("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest", "domadmin")
    assert 'UG="$(id -u "$U"):$(id -g "$U")"' in cmd
    assert 'chown -R "$U:$U"' not in cmd

    # public_url=http://localhost:8080 falls back to browser request base_url (http://testserver)
    async with _make_client(tmp_path / "v036", public_url="http://localhost:8080") as (client, app):
        await _login(client)
        csrf = _extract_csrf((await client.get("/")).text)

        # Reveal commands on enrollment token must use http://testserver, NOT http://localhost:8080
        await client.post(
            "/agents/enrollments/create",
            data={"csrf_token": csrf, "label": "FallbackTest", "expires_hours": "24", "max_uses": "5"},
        )
        async with app.state.runtime.session_factory() as session:
            enr = (await session.execute(select(AgentEnrollment).where(AgentEnrollment.label == "FallbackTest"))).scalar_one()
            enr_id = enr.id
        r_rev = await client.get(f"/agents/enrollments/{enr_id}/commands")
        assert r_rev.status_code == 200
        j = r_rev.json()
        assert "http://testserver/downloads/" in j["win_cmd"]
        assert "localhost:8080" not in j["win_cmd"]

        # General Server with Docker socket permission denied -> error fact NOT stored & Docker card NOT rendered
        docker_err_inv = {
            "os_family": "linux",
            "os_version_summary": "Debian 12 (UCS)",
            "facts": [
                {
                    "probe_slug": "docker",
                    "summary_badge": "Docker (no socket access)",
                    "status": "warning",
                    "data": {"error": "permission denied", "total_containers": 0, "running_containers": 0},
                }
            ],
        }
        async with app.state.runtime.session_factory() as session:
            gen_srv = Host(hostname="ucs-dc02", address="192.0.2.91", os_family="linux", server_type="server")
            doc_srv = Host(hostname="docker-01", address="192.0.2.92", os_family="linux", server_type="docker")
            session.add_all([gen_srv, doc_srv])
            await session.commit()
            gen_id, doc_id = gen_srv.id, doc_srv.id

            await ingest_host_inventory(session, gen_srv, docker_err_inv)
            await ingest_host_inventory(session, doc_srv, docker_err_inv)

            gen_fact = (
                await session.execute(select(HostFact).where(HostFact.host_id == gen_id, HostFact.probe_slug == "docker"))
            ).scalar_one_or_none()
            doc_fact = (
                await session.execute(select(HostFact).where(HostFact.host_id == doc_id, HostFact.probe_slug == "docker"))
            ).scalar_one_or_none()
            assert gen_fact is None
            assert doc_fact is not None and "no socket access" in doc_fact.summary_badge

        pg_gen = await client.get(f"/hosts/{gen_id}")
        assert pg_gen.status_code == 200 and "Docker &amp; Stacks" not in pg_gen.text
        pg_doc = await client.get(f"/hosts/{doc_id}")
        assert pg_doc.status_code == 200 and "Docker &amp; Stacks" in pg_doc.text and "no socket access" in pg_doc.text

        # Switching docker-01 from Docker Host -> General Server immediately clears stale Docker warning fact
        r_ed = await client.post(
            f"/hosts/{doc_id}/edit",
            data={
                "csrf_token": csrf,
                "hostname": "docker-01",
                "address": "192.0.2.92",
                "os_family": "linux",
                "server_type": "server",
                "transport_mode": "ssh",
            },
        )
        assert r_ed.status_code == 303
        async with app.state.runtime.session_factory() as session:
            cleared = (
                await session.execute(select(HostFact).where(HostFact.host_id == doc_id, HostFact.probe_slug == "docker"))
            ).scalar_one_or_none()
            assert cleared is None















