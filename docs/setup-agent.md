# Compiled Hybrid Agent (`lux-agent`) Setup

`lux-agent` is a single zero-dependency Go binary for Windows (`amd64`/`arm64`) and Linux (`amd64`/`arm64`). Use it for roaming laptops, NAT'd/off-VPN workstations, or endpoints where you prefer zero inbound firewall ports.

## Features
* **Push:** Scheduled outbound HTTPS heartbeats & full inventory check-ins (`/api/v1/agent/checkin`).
* **Pull:** Persistent outbound HTTPS SSE stream (`/api/v1/agent/stream`) enabling instant server-triggered scans, OS patching (running natively as `LocalSystem` / `root`), and script execution with live log streaming.
* **Offline Resilience:** Jobs triggered while a machine is asleep queue on the server and execute automatically on reconnection.

## Enrollment (1-Click from UI)

1. Navigate to **Networks & Agents**.
2. Under **Compiled Agent**, create an **Enrollment Token** (optionally scoped to a network, tag set, max uses, and expiration).
3. Copy the generated PowerShell (Windows) or Bash (Linux) 1-liner and run it on the target endpoint. The binary downloads directly from your self-hosted Lux server at `/downloads/` with zero external internet access required.

## Manual Cross-Compilation (Optional)

```bash
cd agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o ../downloads/lux-agent-windows-amd64.exe ./cmd/lux-agent
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -o ../downloads/lux-agent-linux-amd64 ./cmd/lux-agent
```
