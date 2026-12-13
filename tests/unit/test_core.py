"""Unit tests for Lux vault crypto, TOFU host keys, CIDR discovery, patch chains, and runners."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag

from lux.branding.service import save_branding_asset
from lux.runners.linux_update import build_linux_update_script
from lux.runners.patch_chain import (
    compute_missing_chain_steps,
    infer_artifact_kind,
    infer_version_tag,
)
from lux.runners.win_update import build_windows_update_script
from lux.security.auth import (
    LoginRateLimiter,
    OneTimeSecretStore,
    SessionSigner,
    hash_password,
    verify_password,
)
from lux.security.hostkeys import HostKeyMismatchError, verify_or_pin_host_key
from lux.security.vault import SecretVault, generate_ed25519_keypair, generate_master_key
from lux.transport.discovery import expand_targets, infer_os_from_banner, parse_cidr_list
from lux.transport.ssh_client import (
    _decode_encoded_powershell,
    build_linux_openssh_bootstrap,
    build_windows_openssh_bootstrap,
    encode_powershell_command,
)


def test_vault_roundtrip_and_aad_tamper_detection():
    vault = SecretVault(generate_master_key())
    blob = vault.encrypt_json({"username": "admin", "password": "secret"}, aad="credentials:abc")
    assert vault.decrypt_json(blob, aad="credentials:abc") == {"username": "admin", "password": "secret"}

    with pytest.raises(InvalidTag):
        vault.decrypt_json(blob, aad="credentials:wrong")


def test_ed25519_keypair_and_onboarding_generators():
    priv, pub, fp = generate_ed25519_keypair("fleet@lux")
    assert "BEGIN OPENSSH PRIVATE KEY" in priv
    assert pub.startswith("ssh-ed25519 ")
    assert fp.startswith("SHA256:")

    win_cmd = build_windows_openssh_bootstrap(pub)
    assert "OpenSSH.Server" in win_cmd
    assert "administrators_authorized_keys" in win_cmd
    assert "WriteAllLines" in win_cmd
    assert "icacls $k /reset" in win_cmd
    assert "*S-1-5-32-544:F" in win_cmd
    assert "/setowner '*S-1-5-32-544'" in win_cmd

    lnx_cmd = build_linux_openssh_bootstrap(pub, username="ops")
    assert lnx_cmd.startswith("sudo sh -c ")
    assert "useradd -m" in lnx_cmd
    assert "/etc/sudoers.d" in lnx_cmd
    assert "authorized_keys" in lnx_cmd
    assert "tail -c 1" in lnx_cmd
    assert "chmod 600" in lnx_cmd

    sample_ps = "Write-Output 'hello — lux'"
    enc_ps = encode_powershell_command(sample_ps)
    assert "-OutputFormat Text" in enc_ps
    assert _decode_encoded_powershell(enc_ps) == sample_ps
    assert _decode_encoded_powershell("echo hello") is None


def test_tofu_host_key_pinning_and_mismatch():
    _, pub1, _ = generate_ed25519_keypair("host1")
    _, pub2, _ = generate_ed25519_keypair("host2")

    first = verify_or_pin_host_key("ws-01", None, pub1)
    assert first.trusted and first.newly_pinned

    second = verify_or_pin_host_key("ws-01", first.pinned_key, pub1)
    assert second.trusted and not second.newly_pinned

    with pytest.raises(HostKeyMismatchError):
        verify_or_pin_host_key("ws-01", first.pinned_key, pub2)


def test_cidr_parsing_exclusions_and_banner_inference():
    cidrs = parse_cidr_list("192.0.2.0/30, 198.51.100.5/32")
    assert cidrs == ["192.0.2.0/30", "198.51.100.5/32"]

    ips = expand_targets(["192.0.2.0/29"], excluded_cidrs=["192.0.2.2/32", "192.0.2.4/31"])
    assert "192.0.2.1" in ips
    assert "192.0.2.2" not in ips
    assert "192.0.2.4" not in ips
    assert "192.0.2.5" not in ips
    assert "192.0.2.6" in ips

    assert infer_os_from_banner("SSH-2.0-OpenSSH_for_Windows_9.5") == "windows"
    assert infer_os_from_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13") == "linux"


def test_ordered_patch_chain_skips_installed_versions():
    steps = [
        SimpleNamespace(step_order=1, target_version="R18"),
        SimpleNamespace(step_order=2, target_version="R20"),
        SimpleNamespace(step_order=3, target_version="R22"),
    ]
    missing = compute_missing_chain_steps(steps, "R19")
    assert [s.target_version for s in missing] == ["R20", "R22"]

    up_to_date = compute_missing_chain_steps(steps, "R22")
    assert up_to_date == []

    assert infer_artifact_kind("QBD_2024_R22.msp") == "msp"
    assert infer_version_tag("QBD_2024_R22.msp") == "R22"


def test_update_script_builders():
    trampoline = build_windows_update_script("run123", use_trampoline=True, uso_refresh=True)
    assert "NT AUTHORITY\\SYSTEM" in trampoline
    assert "Register-ScheduledTask" in trampoline
    assert "Unregister-ScheduledTask" in trampoline

    direct = build_windows_update_script("run123", use_trampoline=False, uso_refresh=True)
    assert "UsoClient.exe" in direct
    assert "Microsoft.Update.Session" in direct

    encoded = encode_powershell_command("Write-Output 'ok'")
    assert encoded.startswith("powershell.exe -NoProfile -NonInteractive")

    linux = build_linux_update_script(security_only=True, reboot_policy="if_required")
    assert "apt-get" in linux and "dnf" in linux and "LUX_REBOOT_REQUIRED" in linux


def test_auth_primitives_and_branding_svg_sanitizer(tmp_path: Path):
    h = hash_password("correct-horse-battery")
    assert verify_password(h, "correct-horse-battery")
    assert not verify_password(h, "wrong-password")

    signer = SessionSigner("test-secret-key")
    cookie = signer.create_session_cookie("admin")
    assert signer.verify_session_cookie(cookie) == "admin"
    csrf = signer.create_csrf_token("marker-1")
    assert signer.verify_csrf_token(csrf, "marker-1")
    assert not signer.verify_csrf_token(csrf, "other")

    rl = LoginRateLimiter(max_free_attempts=2, base_lock_seconds=10.0)
    assert rl.record_failure("192.0.2.9") == 0
    assert rl.record_failure("192.0.2.9") >= 10
    rl.record_success("192.0.2.9")
    assert rl.check_retry_after("192.0.2.9") == 0

    store = OneTimeSecretStore()
    k = store.put({"token": "once"})
    assert store.pop(k) == {"token": "once"}
    assert store.pop(k) is None

    # SVG XSS blocked
    with pytest.raises(ValueError, match="disallowed"):
        save_branding_asset(tmp_path, "logo_light", "bad.svg", b"<svg><script>alert(1)</script></svg>")
    saved = save_branding_asset(tmp_path, "logo_light", "clean.svg", b"<svg viewBox='0 0 10 10'></svg>")
    assert saved == "logo_light.svg"


def test_security_regressions():
    from lux.branding.service import sanitize_http_url
    from lux.transport.ssh_client import ResolvedCredential, _connect_kwargs_from_cred

    # 1. TOFU known_hosts must NOT be None (otherwise AsyncSSH skips validate_host_public_key)
    cred = ResolvedCredential(credential_id="1", name="k", tier="Global", kind="ssh_password", username="u", password="p")
    kw = _connect_kwargs_from_cred(cred, use_tofu=True)
    assert kw["known_hosts"] is not None

    # 2. Linux SSH bootstrap must not use eval
    lnx = build_linux_openssh_bootstrap("ssh-ed25519 AAAA test", username="ops")
    assert "eval " not in lnx
    assert "getent passwd" in lnx

    # 3. Command injection hardening in update runners
    lin_script = build_linux_update_script(reboot_policy="$(id)")
    assert "$(id)" not in lin_script
    assert "env DEBIAN_FRONTEND=noninteractive apt-get" in lin_script

    win_script = build_windows_update_script("run1", use_trampoline=False, exclude_kbs=["KB5001234", "'; calc.exe; '"])
    assert "calc.exe" not in win_script
    assert "KB5001234" in win_script
    assert "ResultCode -notin @(2, 3)" in win_script

    # 4. Lazy CIDR expansion must handle huge IPv6 subnets without OOM
    v6_ips = expand_targets(["2001:db8::/64"], max_hosts=5)
    assert len(v6_ips) == 5

    # 5. support_url rejects javascript: XSS
    with pytest.raises(ValueError):
        sanitize_http_url("javascript:alert(1)")
    assert sanitize_http_url("https://support.example.com") == "https://support.example.com"

