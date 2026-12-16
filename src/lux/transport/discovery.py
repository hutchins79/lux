"""Async CIDR TCP/22 SSH banner discovery scanner for editable LAN/VPN ranges."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class DiscoveredEndpoint:
    ip: str
    port: int
    hostname: str
    ssh_banner: str
    inferred_os: str  # windows | linux | unknown


def parse_cidr_list(raw_text: str) -> list[str]:
    """Parse newline- or comma-separated CIDR strings or single IPs into normalized CIDRs."""
    results: list[str] = []
    for token in raw_text.replace(",", "\n").splitlines():
        item = token.strip()
        if not item:
            continue
        net = ipaddress.ip_network(item, strict=False)
        results.append(str(net))
    return results


def expand_targets_with_meta(
    cidrs: list[str],
    excluded_cidrs: list[str] | None = None,
    *,
    max_hosts: int = 1024,
) -> tuple[list[str], bool]:
    """Expand editable CIDR blocks into IP strings and report whether max_hosts cap truncated the range (B14)."""
    exclusions = [ipaddress.ip_network(c, strict=False) for c in (excluded_cidrs or []) if c.strip()]
    seen: set[str] = set()
    ips: list[str] = []

    for cidr in cidrs:
        if not cidr.strip():
            continue
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        candidates = (net.network_address,) if net.num_addresses == 1 else net.hosts()
        for addr in candidates:
            if any(addr in ex for ex in exclusions):
                continue
            ip_s = str(addr)
            if ip_s not in seen:
                if len(ips) >= max_hosts:
                    return ips, True
                seen.add(ip_s)
                ips.append(ip_s)
    return ips, False


def expand_targets(
    cidrs: list[str],
    excluded_cidrs: list[str] | None = None,
    *,
    max_hosts: int = 1024,
) -> list[str]:
    """Expand editable CIDR blocks into individual IP strings while respecting exclusions."""
    ips, _ = expand_targets_with_meta(cidrs, excluded_cidrs, max_hosts=max_hosts)
    return ips


def infer_os_from_banner(banner: str) -> str:
    lower = banner.lower()
    if "windows" in lower:
        return "windows"
    if any(tok in lower for tok in ("ubuntu", "debian", "linux", "fedora", "rhel", "centos", "alpine", "openssh_")):
        return "linux"
    return "unknown"


async def _probe_single(ip: str, port: int, timeout: float) -> DiscoveredEndpoint | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except Exception:
        return None

    banner = ""
    try:
        raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
        banner = raw.decode("utf-8", errors="ignore").strip()
    except Exception:
        banner = ""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    hostname = ip
    try:
        loop = asyncio.get_running_loop()
        ptr = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=1.0)
        if ptr and ptr[0]:
            hostname = ptr[0].split(".")[0]
    except Exception:
        pass

    return DiscoveredEndpoint(
        ip=ip,
        port=port,
        hostname=hostname,
        ssh_banner=banner,
        inferred_os=infer_os_from_banner(banner),
    )


async def scan_cidrs(
    cidrs: list[str],
    excluded_cidrs: list[str] | None = None,
    *,
    port: int = 22,
    timeout: float = 1.2,
    concurrency: int = 64,
    max_hosts: int = 1024,
) -> list[DiscoveredEndpoint]:
    """Probe editable CIDR ranges concurrently for open SSH endpoints."""
    targets = expand_targets(cidrs, excluded_cidrs, max_hosts=max_hosts)
    sem = asyncio.Semaphore(concurrency)

    async def _bounded(ip: str) -> DiscoveredEndpoint | None:
        async with sem:
            return await _probe_single(ip, port, timeout)

    results = await asyncio.gather(*(_bounded(ip) for ip in targets))
    return [r for r in results if r is not None]


async def discover_network(session, network) -> list[DiscoveredEndpoint]:
    """Scan a Network's CIDRs and insert newly found endpoints into the Discovery Inbox."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    from lux.db.models import Host

    found = await scan_cidrs(
        network.cidrs or [],
        network.excluded_cidrs or [],
        port=network.default_ssh_port or 22,
    )
    existing_rows = (
        await session.execute(select(Host.address, Host.hostname).where(Host.remote_instance_id.is_(None)))
    ).all()
    known_ips = {r[0] for r in existing_rows}
    known_names = {r[1].lower() for r in existing_rows}

    newly_added: list[DiscoveredEndpoint] = []
    now = datetime.now(UTC)
    for ep in found:
        # B14: Deduplicate strictly on IP; disambiguate colliding PTR short names across subnets.
        if ep.ip in known_ips:
            continue
        cand_name = ep.hostname
        if cand_name.lower() in known_names:
            cand_name = f"{ep.hostname}-{ep.ip.replace('.', '-')}"
        if cand_name.lower() in known_names:
            continue
        session.add(
            Host(
                hostname=cand_name,
                address=ep.ip,
                ssh_port=ep.port,
                os_family=ep.inferred_os,
                network_id=network.id,
                ssh_banner=ep.ssh_banner[:256],
                status="discovered",
                last_seen_at=now,
            )
        )
        known_ips.add(ep.ip)
        known_names.add(cand_name.lower())
        newly_added.append(ep)

    network.last_scanned_at = now
    await session.commit()
    return newly_added
