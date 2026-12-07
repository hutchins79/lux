# Proxmox VE Integration

Lux integrates with Proxmox VE via scoped API Tokens (`PVEAPIToken`) for two capabilities:

1. **Automated Pre-Patch VM Snapshots:** Enable *Proxmox pre-patch snapshot* on any Job Template or host update. Lux snapshots the VM (`lux-<run>-<timestamp>`), waits for the Proxmox task UPID to finish, executes the patch, and automatically prunes older `lux-*` snapshots beyond your retention count.
2. **Break-Glass `qm guest exec` Recovery:** If a firewall change or broken `sshd` locks out SSH on a VM, open the host detail page in Lux and use the **Proxmox VE Break-Glass Recovery** panel to restart OpenSSH, re-allow TCP 22, inspect IP addresses, or run an audited emergency command out-of-band via QEMU Guest Agent.

## Recommended Least-Privilege Proxmox Permissions

Create a dedicated Proxmox API token (never `root@pam` password) with a custom role granting only:
* `VM.Audit`
* `VM.Snapshot`
* `VM.Snapshot.Rollback`
* `VM.Monitor` *(only required if using Break-Glass `qm guest exec`)*

Store the token as `user@realm!tokenid=secret` in **Settings -> Credentials & SSH Keys** (Type: **Proxmox VE API Token**), then register the cluster under **Networks & Agents -> Proxmox VE Hypervisors** and click **Sync VMs**.
