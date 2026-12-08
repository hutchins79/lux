"""Proxmox VE REST API client: VM sync, automated pre-patch snapshots, and break-glass guest exec."""

from __future__ import annotations

import asyncio
import base64
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

PROXMOX_NODE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
PROXMOX_SNAP_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def validate_proxmox_node(node: str) -> str:
    clean = (node or "").strip()
    if not PROXMOX_NODE_RE.match(clean):
        raise ValueError(f"Invalid Proxmox node name: {node!r}")
    return clean


def validate_proxmox_snapname(snapname: str) -> str:
    clean = (snapname or "").strip()
    if not PROXMOX_SNAP_RE.match(clean):
        raise ValueError(f"Invalid Proxmox snapshot name: {snapname!r}")
    return clean


@dataclass(frozen=True)
class ProxmoxVMInfo:
    node: str
    vmid: int
    name: str
    status: str
    ip_address: str = ""


class ProxmoxClient:
    """Async Proxmox VE API client authenticated via scoped PVEAPIToken."""

    def __init__(self, api_url: str, api_token: str, *, verify_tls: bool = False) -> None:
        self._base = api_url.rstrip("/")
        if not self._base.endswith("/api2/json"):
            self._base = f"{self._base}/api2/json"
        self._headers = {"Authorization": f"PVEAPIToken={api_token.strip()}"}
        self._verify = verify_tls

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self._base}{path}"
        async with httpx.AsyncClient(verify=self._verify, timeout=30.0) as client:
            resp = await client.request(method, url, headers=self._headers, **kwargs)
            resp.raise_for_status()
            data = resp.json()
            return data.get("data")

    async def test_connection(self) -> dict[str, Any]:
        return await self._request("GET", "/version")

    async def list_vms(self) -> list[ProxmoxVMInfo]:
        nodes = await self._request("GET", "/nodes") or []
        vms: list[ProxmoxVMInfo] = []
        for node_obj in nodes:
            node = node_obj.get("node")
            if not node:
                continue
            qemu_list = await self._request("GET", f"/nodes/{node}/qemu") or []
            for vm in qemu_list:
                vmid = int(vm["vmid"])
                ip_addr = ""
                if vm.get("status") == "running":
                    try:
                        net_data = await self._request("GET", f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")
                        for iface in (net_data or {}).get("result", []):
                            if iface.get("name", "").lower().startswith("lo"):
                                continue
                            for addr in iface.get("ip-addresses", []):
                                if addr.get("ip-address-type") == "ipv4" and not addr["ip-address"].startswith("127."):
                                    ip_addr = addr["ip-address"]
                                    break
                            if ip_addr:
                                break
                    except Exception:
                        pass
                vms.append(
                    ProxmoxVMInfo(
                        node=node,
                        vmid=vmid,
                        name=str(vm.get("name") or f"vm-{vmid}"),
                        status=str(vm.get("status") or "unknown"),
                        ip_address=ip_addr,
                    )
                )
        return vms

    async def wait_for_task(self, node: str, upid: str, *, timeout: int = 180) -> dict[str, Any]:
        safe_node = quote(validate_proxmox_node(node), safe="")
        safe_upid = quote(str(upid).strip(), safe="")
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            st = await self._request("GET", f"/nodes/{safe_node}/tasks/{safe_upid}/status")
            if st and st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    raise RuntimeError(f"Proxmox task {upid} failed: {st.get('exitstatus')}")
                return st
            await asyncio.sleep(1.5)
        raise TimeoutError(f"Proxmox task {upid} timed out after {timeout}s")

    async def create_snapshot(
        self,
        node: str,
        vmid: int,
        snapname: str,
        *,
        description: str = "Automated pre-patch snapshot by Lux",
        include_ram: bool = False,
    ) -> str:
        safe_node = quote(validate_proxmox_node(node), safe="")
        clean_snap = validate_proxmox_snapname(snapname)
        upid = await self._request(
            "POST",
            f"/nodes/{safe_node}/qemu/{int(vmid)}/snapshot",
            data={
                "snapname": clean_snap,
                "description": description,
                "vmstate": 1 if include_ram else 0,
            },
        )
        if upid:
            await self.wait_for_task(node, str(upid))
        return clean_snap

    async def prune_lux_snapshots(self, node: str, vmid: int, *, keep: int = 2, prefix: str = "lux-") -> list[str]:
        safe_node = quote(validate_proxmox_node(node), safe="")
        snaps = await self._request("GET", f"/nodes/{safe_node}/qemu/{int(vmid)}/snapshot") or []
        managed = [
            s for s in snaps
            if isinstance(s, dict) and str(s.get("name", "")).startswith(prefix)
        ]
        managed.sort(key=lambda s: int(s.get("snaptime") or 0), reverse=True)
        pruned: list[str] = []
        for old in managed[max(1, keep) :]:
            name = validate_proxmox_snapname(str(old["name"]))
            safe_snap = quote(name, safe="")
            upid = await self._request("DELETE", f"/nodes/{safe_node}/qemu/{int(vmid)}/snapshot/{safe_snap}")
            if upid:
                await self.wait_for_task(node, str(upid))
            pruned.append(name)
        return pruned

    async def list_snapshots(self, node: str, vmid: int) -> list[dict[str, Any]]:
        safe_node = quote(validate_proxmox_node(node), safe="")
        snaps = await self._request("GET", f"/nodes/{safe_node}/qemu/{int(vmid)}/snapshot") or []
        out = [s for s in snaps if isinstance(s, dict) and s.get("name") and s.get("name") != "current"]
        out.sort(key=lambda s: int(s.get("snaptime") or 0), reverse=True)
        return out

    async def rollback_snapshot(self, node: str, vmid: int, snapname: str) -> str:
        safe_node = quote(validate_proxmox_node(node), safe="")
        clean_snap = validate_proxmox_snapname(snapname)
        safe_snap = quote(clean_snap, safe="")
        upid = await self._request("POST", f"/nodes/{safe_node}/qemu/{int(vmid)}/snapshot/{safe_snap}/rollback")
        if upid:
            await self.wait_for_task(node, str(upid))
        return clean_snap

    async def delete_snapshot(self, node: str, vmid: int, snapname: str) -> str:
        safe_node = quote(validate_proxmox_node(node), safe="")
        clean_snap = validate_proxmox_snapname(snapname)
        safe_snap = quote(clean_snap, safe="")
        upid = await self._request("DELETE", f"/nodes/{safe_node}/qemu/{int(vmid)}/snapshot/{safe_snap}")
        if upid:
            await self.wait_for_task(node, str(upid))
        return clean_snap

    async def vm_power(self, node: str, vmid: int, action: str) -> str:
        """Perform a Proxmox QEMU VM power action: start, shutdown, reboot, stop."""
        if action not in ("start", "shutdown", "reboot", "stop"):
            raise ValueError(f"Unsupported Proxmox power action: {action}")
        safe_node = quote(validate_proxmox_node(node), safe="")
        upid = await self._request("POST", f"/nodes/{safe_node}/qemu/{int(vmid)}/status/{action}")
        if upid:
            await self.wait_for_task(node, str(upid), timeout=120)
        return action

    async def guest_exec(
        self,
        node: str,
        vmid: int,
        command: str,
        args: list[str] | None = None,
        *,
        timeout: int = 60,
    ) -> dict[str, Any]:
        """Run a break-glass command inside a VM via Proxmox QEMU Guest Agent."""
        safe_node = quote(validate_proxmox_node(node), safe="")
        payload: dict[str, Any] = {"command": [command, *(args or [])]}
        res = await self._request("POST", f"/nodes/{safe_node}/qemu/{int(vmid)}/agent/exec", json=payload)
        pid = int(res["pid"])

        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            st = await self._request("GET", f"/nodes/{safe_node}/qemu/{int(vmid)}/agent/exec-status", params={"pid": pid})
            if st and st.get("exited"):
                stdout = st.get("out-data", "")
                stderr = st.get("err-data", "")
                # Proxmox may return plain or base64 depending on binary content
                for field_val in (stdout, stderr):
                    _ = field_val
                return {
                    "exitcode": int(st.get("exitcode", 0)),
                    "stdout": _maybe_b64_decode(stdout),
                    "stderr": _maybe_b64_decode(stderr),
                }
            await asyncio.sleep(1.0)
        raise TimeoutError(f"QEMU guest-exec PID {pid} timed out after {timeout}s")


def _maybe_b64_decode(val: Any) -> str:
    if not val:
        return ""
    text = str(val)
    try:
        raw = base64.b64decode(text, validate=True)
        decoded = raw.decode("utf-8")
        if decoded.isprintable() or "\n" in decoded:
            return decoded
    except Exception:
        pass
    return text
