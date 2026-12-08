"""Per-host Change & Drift History engine comparing consecutive InventorySnapshots."""

from __future__ import annotations

from typing import Any

from lux.db.models import InventorySnapshot


def compute_host_change_history(snapshots: list[InventorySnapshot]) -> list[dict[str, Any]]:
    """Compare consecutive snapshots (newest first) and return human-readable drift entries."""
    if len(snapshots) < 2:
        return []

    # Sort oldest -> newest to diff chronologically, then reverse for newest-first display
    ordered = sorted(snapshots, key=lambda s: s.collected_at)
    timeline: list[dict[str, Any]] = []

    for prev, curr in zip(ordered, ordered[1:], strict=False):
        changes: list[dict[str, str]] = []

        # 1. OS Build / Caption changes
        prev_os = prev.os_info or {}
        curr_os = curr.os_info or {}
        prev_build = str(prev_os.get("build") or prev_os.get("kernel") or "")
        curr_build = str(curr_os.get("build") or curr_os.get("kernel") or "")
        if prev_build and curr_build and prev_build != curr_build:
            changes.append({"category": "os", "label": "OS Build / Kernel", "detail": f"{prev_build} -> {curr_build}"})

        # 2. Hardware changes (RAM, CPU cores, BIOS, IP addresses)
        prev_hw = prev.hardware_info or {}
        curr_hw = curr.hardware_info or {}
        if prev_hw.get("ram_total_mb") and curr_hw.get("ram_total_mb") and prev_hw["ram_total_mb"] != curr_hw["ram_total_mb"]:
            changes.append(
                {
                    "category": "hardware",
                    "label": "Memory",
                    "detail": f"{prev_hw['ram_total_mb']} MB -> {curr_hw['ram_total_mb']} MB",
                }
            )
        if prev_hw.get("bios_version") and curr_hw.get("bios_version") and prev_hw["bios_version"] != curr_hw["bios_version"]:
            changes.append(
                {
                    "category": "hardware",
                    "label": "BIOS",
                    "detail": f"{prev_hw['bios_version']} -> {curr_hw['bios_version']}",
                }
            )
        prev_ips = sorted(set(prev_hw.get("ip_addresses") or []))
        curr_ips = sorted(set(curr_hw.get("ip_addresses") or []))
        if prev_ips and curr_ips and prev_ips != curr_ips:
            changes.append(
                {
                    "category": "network",
                    "label": "IP Addresses",
                    "detail": f"{', '.join(prev_ips)} -> {', '.join(curr_ips)}",
                }
            )

        # 3. Pending updates delta
        prev_pend = len(prev.pending_updates or [])
        curr_pend = len(curr.pending_updates or [])
        if prev_pend != curr_pend:
            changes.append(
                {
                    "category": "updates",
                    "label": "Pending Updates",
                    "detail": f"{prev_pend} -> {curr_pend}",
                }
            )

        # 4. Software added / removed / upgraded
        prev_sw = {
            str(s.get("name", "")): str(s.get("version", ""))
            for s in (prev.software_digest or [])
            if isinstance(s, dict) and s.get("name")
        }
        curr_sw = {
            str(s.get("name", "")): str(s.get("version", ""))
            for s in (curr.software_digest or [])
            if isinstance(s, dict) and s.get("name")
        }
        if prev_sw and curr_sw:
            added = sorted(set(curr_sw) - set(prev_sw))
            removed = sorted(set(prev_sw) - set(curr_sw))
            upgraded = sorted(
                name for name in (set(curr_sw) & set(prev_sw)) if curr_sw[name] != prev_sw[name]
            )
            for name in added[:15]:
                ver = f" ({curr_sw[name]})" if curr_sw[name] else ""
                changes.append({"category": "sw_added", "label": "+ Installed", "detail": f"{name}{ver}"})
            if len(added) > 15:
                changes.append({"category": "sw_added", "label": "+ Installed", "detail": f"...and {len(added) - 15} more"})
            for name in upgraded[:15]:
                changes.append(
                    {
                        "category": "sw_upgraded",
                        "label": "Upgraded",
                        "detail": f"{name}: {prev_sw[name] or '?'} -> {curr_sw[name] or '?'}",
                    }
                )
            if len(upgraded) > 15:
                changes.append({"category": "sw_upgraded", "label": "Upgraded", "detail": f"...and {len(upgraded) - 15} more"})
            for name in removed[:15]:
                changes.append({"category": "sw_removed", "label": "- Removed", "detail": name})
            if len(removed) > 15:
                changes.append({"category": "sw_removed", "label": "- Removed", "detail": f"...and {len(removed) - 15} more"})

        if changes:
            timeline.append({"collected_at": curr.collected_at, "changes": changes})

    timeline.reverse()
    return timeline
