"""TOFU (Trust On First Use) SSH host key pinning helpers."""

from __future__ import annotations

from dataclasses import dataclass

from lux.security.vault import compute_ssh_public_key_fingerprint


class HostKeyMismatchError(RuntimeError):
    """Raised when a remote SSH server presents a key different from the pinned TOFU key."""

    def __init__(self, hostname: str, expected_fp: str, presented_fp: str) -> None:
        self.hostname = hostname
        self.expected_fp = expected_fp
        self.presented_fp = presented_fp
        super().__init__(
            f"SSH host key mismatch for {hostname}: expected {expected_fp}, got {presented_fp}. "
            "Verify host identity and re-pin in Lux before retrying."
        )


@dataclass(frozen=True)
class HostKeyCheckResult:
    trusted: bool
    newly_pinned: bool
    pinned_key: str
    fingerprint: str


def verify_or_pin_host_key(
    hostname: str,
    pinned_key: str | None,
    presented_openssh_key: str,
) -> HostKeyCheckResult:
    """Verify presented SSH public key against pinned key, or pin on first connect."""
    normalized_presented = " ".join(presented_openssh_key.strip().split()[:2])
    presented_fp = compute_ssh_public_key_fingerprint(normalized_presented)

    if not pinned_key:
        return HostKeyCheckResult(
            trusted=True,
            newly_pinned=True,
            pinned_key=normalized_presented,
            fingerprint=presented_fp,
        )

    normalized_pinned = " ".join(pinned_key.strip().split()[:2])
    if normalized_pinned == normalized_presented:
        return HostKeyCheckResult(
            trusted=True,
            newly_pinned=False,
            pinned_key=normalized_pinned,
            fingerprint=presented_fp,
        )

    expected_fp = compute_ssh_public_key_fingerprint(normalized_pinned)
    raise HostKeyMismatchError(hostname, expected_fp, presented_fp)
