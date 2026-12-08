"""Pure-stdlib Wake-on-LAN (WoL) UDP magic packet sender."""

from __future__ import annotations

import re
import socket

_MAC_CLEAN_RE = re.compile(r"^[0-9a-fA-F]{12}$")


def normalize_mac(mac: str) -> str:
    """Validate and normalize a MAC address to uppercase colon-separated form."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", (mac or "").strip())
    if not _MAC_CLEAN_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address: '{mac}'")
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))


def build_magic_packet(mac: str) -> bytes:
    norm = normalize_mac(mac).replace(":", "")
    mac_bytes = bytes.fromhex(norm)
    return b"\xff" * 6 + mac_bytes * 16


def send_wake_on_lan(mac: str, *, broadcast: str = "255.255.255.255", port: int = 9) -> str:
    """Send a Wake-on-LAN magic packet over UDP broadcast. Returns normalized MAC."""
    norm = normalize_mac(mac)
    packet = build_magic_packet(norm)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, port))
    return norm
