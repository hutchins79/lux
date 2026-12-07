# Multi-Instance Federation (Linking Work LAN to Home Dashboard)

Lux allows you to link one or more remote Lux installations (for example, an instance running on a **Work LAN** or branch office) into a single primary **Hub** dashboard (e.g., at Home or HQ).

## Two Supported Modes

### 1. Direct Pull (Hub -> Spoke HTTPS)
Best when your Hub can reach the remote Lux instance over Tailscale, WireGuard, or an authenticated HTTPS reverse proxy:
1. On the **Remote (Work) Lux** instance, open **Settings -> AI Agent Portal & API** and issue a token with `fleet:read` (and optionally `fleet:run` if you want to trigger remote scans/jobs from the Hub).
2. On your **Primary (Home) Lux** instance, open **Settings -> Instances & Federation**, select **Direct Pull**, enter the remote URL and token, and click **Link Instance** -> **Sync Now**.

### 2. Outbound Spoke Relay (Spoke -> Hub HTTPS — Zero Inbound Ports)
Best when the remote site sits behind a strict firewall with no inbound ports open:
1. On your **Primary (Home) Lux** instance, open **Settings -> Instances & Federation**, choose **Outbound Spoke Relay**, and click **Link Instance**.
2. Copy the generated one-time `lux_fed_...` token and Hub sync URL (`POST https://hub.example.net/api/v1/federation/sync`).
3. Have the remote site periodically push its `/api/v1/federation/snapshot` payload to that endpoint with `Authorization: Bearer <token>`.

All SSH keys, passwords, and Proxmox API tokens remain strictly local to each site and are never transmitted across federated links.
