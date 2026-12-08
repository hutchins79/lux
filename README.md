<p align="center">
  <img src="src/lux/web/static/branding/lux-icon-192.png" alt="Lux" width="84" height="84" />
</p>

<h1 align="center">Lux — Asset Management</h1>

**Self-hosted, customizable hybrid SSH + compiled agent asset inventory, OS patching, and software deployment platform for Windows and Linux.**

Lux is built as a clean, modern, zero-SMB asset management and patching platform — engineered to survive Windows 11 24H2/25H2 SMB signing & NTLM hardening without opaque credential pinning or enterprise bloat.

## Highlights

* **Zero-SMB Hybrid Transport** — Manage always-on LAN/VPN boxes agentlessly over **OpenSSH/SFTP (TCP 22)** (domain-joined, workgroup, and Linux identically) **and** roaming/NAT'd workstations with the compiled single-binary Go **`lux-agent`** (outbound HTTPS push + real-time SSE pull).
* **Multi-Instance Federation** — Link remote Lux installations (e.g., a Work LAN instance) into your primary Home/HQ dashboard via **Direct Pull** or **Outbound Spoke Relay** (zero inbound ports on the remote firewall).
* **Deterministic Windows & Linux Patching** — Built-in `NT AUTHORITY\SYSTEM` Scheduled Task trampoline (over SSH) or native `SYSTEM` service context (via `lux-agent`), automatic **USO UI refresh**, Linux `apt`/`dnf`/`apk`/`pacman` upgrades, coordinated reboots, and Canary / Serial / Parallel rollouts.
* **Durable Artifact Vault & Ordered Patch Chains** — Host `.msp`, `.msi`, `.exe`, `.deb`, `.rpm`, and scripts with SHA-256 verification and idempotent sequential patch chains (including QuickBooks Desktop `R`-level registry verification, service stop/start, and Defender exclusion checks).
* **Editable Network Ranges & Proxmox VE Safety** — Manage editable LAN/VPN CIDRs with opt-in TCP/22 discovery into a review Inbox, plus automated **Proxmox pre-patch VM snapshots** and **break-glass `qm guest exec`** recovery.
* **Modern Light/Dark UI & Customizable Appearance** — 100% air-gapped UI (zero external CDNs) with Light/Dark/System themes, accent presets, and live-customizable product name, logos, favicon, custom CSS, branded alerts, and customizable agent service names.
* **Universal AI Agent Portal & Alerts** — Native **Telegram**, **Email (SMTP)**, and webhook alerts, OpenAPI REST (`/api/v1`), and a **FastMCP (`/mcp`)** AI Agent Portal with scoped Bearer tokens and a human-in-the-loop Approval Queue.

## Quick Start (Docker Compose)

Prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) are published automatically to GitHub Container Registry (`ghcr.io/hutchins79/lux:latest`):

```yaml
services:
  lux:
    image: ghcr.io/hutchins79/lux:latest
    container_name: lux
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      LUX_ADMIN_PASSWORD: "change-me-strong-password"
    volumes:
      - lux_data:/data

volumes:
  lux_data:
```

Or clone this repository and run:

```bash
cp .env.example .env
# Generate a 32-byte master key and set LUX_MASTER_KEY & LUX_ADMIN_PASSWORD in .env
docker compose pull && docker compose up -d
```

Open `http://localhost:8080` and sign in with your configured admin password.

## Documentation

* [Design & Architecture](docs/DESIGN.md)
* [Windows OpenSSH Setup](docs/setup-windows-openssh.md)
* [Compiled Agent (`lux-agent`) Setup](docs/setup-agent.md)
* [Multi-Instance Federation](docs/setup-federation.md)
* [Proxmox VE Integration](docs/setup-proxmox.md)
* [Appearance & Theme Customization](docs/setup-appearance.md)

## License

MIT
