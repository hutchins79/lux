# Lux — Design Document

> **Project Name:** `lux` *(fully white-labelable)*  
> **Purpose:** Self-hosted, hybrid **OpenSSH + Compiled Agent** fleet inventory, OS patching, and package/script deployment platform for **Windows and Linux** — built as a lean, modern, zero-SMB alternative to Lansweeper.  
> **Target Environment:** Single Docker container (`amd64` & `arm64`) bundling the Python control plane and pre-compiled Go `lux-agent` binaries, SQLite WAL default, zero external CDNs, with multi-site federation.

---

## 1. Core Architecture

1. **Zero-SMB Hybrid Transport**
   * **Agentless OpenSSH/SFTP (TCP 22):** Eliminates SMB signing (`24H2`/`25H2`), NTLM, and Remote Registry failures. Works identically across Active Directory domain-joined hosts, workgroup hosts, and Linux servers.
   * **Compiled `lux-agent` (Go Static Binary):** Zero-dependency binary (Windows Service / Linux `systemd`) for roaming laptops, NAT'd workstations, and zero-inbound-port sites. Supports scheduled outbound **HTTPS push check-ins** plus real-time **outbound HTTPS SSE command dispatch** (pull) with offline queuing and SHA-256 artifact staging.
   * **Transparent 3-Tier Credential Resolution:** `Host Override` > `Network Default` > `Global Default` — always displayed in the UI and recorded in every run transcript.
2. **Multi-Instance Federation**
   * Link remote Lux instances (e.g., a Work LAN install) directly into a primary Home/HQ Lux dashboard via **Direct Pull (HTTPS)** or **Outbound Spoke Relay** (remote site dials out so zero inbound ports are needed).
   * Credentials and hypervisor tokens stay strictly local to each site; federation tokens carry scoped permissions (`fed:read`, `fed:scan`, `fed:run`).
3. **Deterministic Patching & Durable Artifact Vault**
   * **Windows Updates:** Ephemeral `NT AUTHORITY\SYSTEM` Scheduled Task trampoline (over SSH) or native `SYSTEM` service context (via `lux-agent`) + built-in **USO UI Refresh** + coordinated reboot/re-scan.
   * **Linux Updates:** Native `apt`, `dnf`, `yum`, `apk`, `pacman` runner with reboot-required detection.
   * **Durable Artifact Vault (`/data/vault`):** SHA-256-indexed `.msp`, `.msi`, `.exe`, `.deb`, `.rpm`, `.ps1`, `.sh` files powering single deploys, parameterized scripts, and **idempotent ordered patch chains** (such as QuickBooks Desktop `R1->R22` `.msp` sequences with service stop/start, Defender exclusion checks, and registry verification).
4. **Editable Network Ranges, Discovery & Proxmox VE Safety**
   * Manage named Networks/Zones with editable CIDRs, exclusions, per-network defaults, `ProxyJump` bastions, and opt-in TCP/22 banner discovery into a reviewable Inbox.
   * Proxmox VE API integration for **automated pre-patch VM snapshots** (with retention pruning) and **break-glass `qm guest exec`** recovery.
5. **Modern Light/Dark Themed UI & First-Class White-Labeling**
   * Clean, air-gapped UI with Light, Dark, and System theme modes plus curated accent presets.
   * Zero hardcoded branding: live-editable product name, light/dark logos, favicon, accent color, custom CSS, branded Telegram/Email alerts, and white-labelable agent service names.
6. **Universal AI Agent Portal & REST API**
   * OpenAPI REST (`/api/v1`) and Streamable HTTP **FastMCP (`/mcp`)** portal usable by any MCP-compatible AI agent or external dashboard, with scoped Bearer tokens (`fleet:read`, `fleet:scan`, `fleet:run`, `fleet:breakglass`) and a human-in-the-loop **Approval Queue**.

---

## 2. Security Model

* **Encryption at Rest (`LUX_MASTER_KEY`):** AES-256-GCM with HKDF-derived keys, random 96-bit nonces, and per-record AAD (`table:id`) for all SSH keys, passwords, Proxmox API tokens, federation secrets, and alert credentials.
* **Hashed Tokens:** Agent tokens (`lux_agt_`), enrollment tokens (`lux_enr_`), federation tokens (`lux_fed_`), and API/MCP tokens (`lux_`) are stored as SHA-256 hashes only and shown once via Post/Redirect/Get.
* **TOFU Host Keys:** SSH host keys are pinned on first connection and fail closed on mismatch until explicitly verified and re-pinned.
* **Admin Hardening:** Argon2id passwords, per-IP exponential backoff login rate limiting, CSRF protection on all mutations, air-gapped CSP headers, optional Reverse-Proxy Forward-Auth SSO, and consistent hot SQLite `.backup` downloads.
