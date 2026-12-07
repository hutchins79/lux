# Windows 11 (24H2 / 25H2) OpenSSH Setup

Lux manages Windows endpoints over **OpenSSH (TCP 22)** with Ed25519 public-key authentication — bypassing SMB signing (`C$`/`ADMIN$`), NTLM deprecation, and Remote Registry requirements on both Active Directory domain-joined and workgroup machines.

## 1-Click Onboarding from the Lux UI

1. Open **Settings -> Credentials & SSH Keys** and click **Generate Ed25519 Keypair**.
2. Click **Copy** next to the generated **Windows 11 24H2/25H2 OpenSSH 1-Liner**.
3. Run it in an elevated PowerShell window on the target machine. It will:
   * Install the built-in `OpenSSH.Server` Windows capability
   * Set `sshd` to `Automatic` and start it
   * Create an inbound Windows Firewall rule for TCP 22
   * Append the public key to `C:\ProgramData\ssh\administrators_authorized_keys`
   * Lock down NTFS ACLs so only `SYSTEM` and `Administrators` have access (required by OpenSSH for admin accounts)

## How Windows Updates Avoid `E_ACCESSDENIED`

When running Windows Updates over OpenSSH, Lux automatically wraps `Microsoft.Update.Session` inside a self-cleaning ephemeral **`NT AUTHORITY\SYSTEM` Scheduled Task trampoline**, streams per-KB output back over SSH, runs a **USO UI refresh** so Windows Settings reflects 0 pending updates, and cleans up the task when finished.
