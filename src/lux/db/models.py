"""Core SQLAlchemy 2.0 ORM models for Lux."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lux.db.base import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class Credential(Base):
    __tablename__ = "credentials"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(32))  # ssh_key | ssh_password | proxmox_token
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    encrypted_payload: Mapped[bytes] = mapped_column(LargeBinary)
    public_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    key_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    description: Mapped[str] = mapped_column(String(256), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class RemoteInstance(Base):
    """Federated remote Lux server (e.g. Work LAN linked into Home Dashboard)."""

    __tablename__ = "remote_instances"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    mode: Mapped[str] = mapped_column(String(32), default="direct_pull")  # direct_pull | spoke_relay
    base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    encrypted_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    token_prefix: Mapped[str | None] = mapped_column(String(24), nullable=True)
    badge_color: Mapped[str] = mapped_column(String(16), default="#3b82f6")
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(32), default="unknown")  # online | stale | offline | unknown
    remote_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    permissions: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["fed:read", "fed:scan", "fed:run"])
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Network(Base):
    """Editable network / site / VPN range with optional discovery and SSH defaults."""

    __tablename__ = "networks"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    description: Mapped[str] = mapped_column(String(256), default="")
    cidrs: Mapped[list[str]] = mapped_column(JSON, default=list)
    excluded_cidrs: Mapped[list[str]] = mapped_column(JSON, default=list)
    default_ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    default_credential_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    jump_host: Mapped[str | None] = mapped_column(String(256), nullable=True)
    jump_host_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    jump_credential_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    discovery_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    discovery_cron: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    default_credential: Mapped[Credential | None] = relationship(foreign_keys=[default_credential_id])
    jump_credential: Mapped[Credential | None] = relationship(foreign_keys=[jump_credential_id])


class ProxmoxServer(Base):
    __tablename__ = "proxmox_servers"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    api_url: Mapped[str] = mapped_column(String(512))
    credential_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    credential: Mapped[Credential | None] = relationship(foreign_keys=[credential_id])


class AgentEnrollment(Base):
    """Time/count-bounded token used by compiled lux-agent to enroll a host."""

    __tablename__ = "agent_enrollments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    label: Mapped[str] = mapped_column(String(128))
    token_prefix: Mapped[str] = mapped_column(String(24))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    encrypted_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    network_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("networks.id", ondelete="SET NULL"), nullable=True
    )
    default_tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    max_uses: Mapped[int | None] = mapped_column(Integer, nullable=True)
    use_count: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (
        UniqueConstraint("remote_instance_id", "hostname", name="uq_host_instance_hostname"),
        Index("uq_local_host_hostname", "hostname", unique=True, sqlite_where=text("remote_instance_id IS NULL")),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    remote_instance_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("remote_instances.id", ondelete="CASCADE"), nullable=True, index=True
    )
    remote_host_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    hostname: Mapped[str] = mapped_column(String(255), index=True)
    address: Mapped[str] = mapped_column(String(255))
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    transport_mode: Mapped[str] = mapped_column(String(16), default="ssh")  # ssh | agent | hybrid
    agent_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    agent_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_online: Mapped[bool] = mapped_column(Boolean, default=False)

    os_family: Mapped[str] = mapped_column(String(32), default="unknown")  # windows | linux | unknown
    server_type: Mapped[str] = mapped_column(String(32), default="server", index=True)
    os_version_summary: Mapped[str] = mapped_column(String(256), default="")
    domain_or_workgroup: Mapped[str] = mapped_column(String(128), default="")

    network_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("networks.id", ondelete="SET NULL"), nullable=True, index=True
    )
    credential_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True
    )
    proxmox_server_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("proxmox_servers.id", ondelete="SET NULL"), nullable=True
    )
    proxmox_node: Mapped[str | None] = mapped_column(String(128), nullable=True)
    proxmox_vmid: Mapped[int | None] = mapped_column(Integer, nullable=True)

    ssh_host_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    ssh_banner: Mapped[str | None] = mapped_column(String(256), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="active", index=True)  # discovered | active | ignored | offline

    reboot_required: Mapped[bool] = mapped_column(Boolean, default=False)
    pending_updates_count: Mapped[int] = mapped_column(Integer, default=0)
    disk_max_used_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")

    # Hardware identity & asset lifecycle tracking
    manufacturer: Mapped[str] = mapped_column(String(128), default="")
    model: Mapped[str] = mapped_column(String(128), default="")
    serial_number: Mapped[str] = mapped_column(String(128), default="")
    bios_version: Mapped[str] = mapped_column(String(128), default="")
    mac_address: Mapped[str] = mapped_column(String(64), default="")
    ip_addresses: Mapped[list[str]] = mapped_column(JSON, default=list)
    last_logged_in_user: Mapped[str] = mapped_column(String(128), default="")
    asset_tag: Mapped[str] = mapped_column(String(128), default="")
    owner: Mapped[str] = mapped_column(String(128), default="")
    location: Mapped[str] = mapped_column(String(128), default="")
    purchase_date: Mapped[str] = mapped_column(String(32), default="")
    warranty_expires: Mapped[str] = mapped_column(String(32), default="")
    maintenance_mode: Mapped[bool] = mapped_column(Boolean, default=False)
    offline_strikes: Mapped[int] = mapped_column(Integer, default=0)
    last_disk_alert_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_inventory_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    remote_instance: Mapped[RemoteInstance | None] = relationship()
    network: Mapped[Network | None] = relationship()
    credential: Mapped[Credential | None] = relationship()
    proxmox_server: Mapped[ProxmoxServer | None] = relationship()
    facts: Mapped[list[HostFact]] = relationship(back_populates="host", cascade="all, delete-orphan")


class InventorySnapshot(Base):
    __tablename__ = "inventory_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(32), ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    os_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    hardware_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    security_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    software_digest: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list)
    pending_updates: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    reboot_required: Mapped[bool] = mapped_column(Boolean, default=False)


class InstalledSoftware(Base):
    __tablename__ = "installed_software"
    __table_args__ = (Index("ix_software_name", "name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(32), ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(256))
    version: Mapped[str] = mapped_column(String(128), default="")
    publisher: Mapped[str] = mapped_column(String(256), default="")
    install_date: Mapped[str] = mapped_column(String(64), default="")


class HostFact(Base):
    """Structured custom fact probe output per host (e.g. QBD edition/R-level, Docker)."""

    __tablename__ = "host_facts"
    __table_args__ = (UniqueConstraint("host_id", "probe_slug", name="uq_host_fact_probe"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(32), ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    probe_slug: Mapped[str] = mapped_column(String(64))
    summary_badge: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="ok")  # ok | drift | warning | error
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    host: Mapped[Host] = relationship(back_populates="facts")


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    filename: Mapped[str] = mapped_column(String(256))
    rel_path: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    kind: Mapped[str] = mapped_column(String(32), default="package")  # msp | msi | exe | deb | rpm | script | archive
    version_tag: Mapped[str] = mapped_column(String(64), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PatchChain(Base):
    __tablename__ = "patch_chains"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(String(256), default="")
    probe_slug: Mapped[str] = mapped_column(String(64), default="qbd")
    pre_hooks: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    post_hooks: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    steps: Mapped[list[PatchChainStep]] = relationship(
        back_populates="chain", cascade="all, delete-orphan", order_by="PatchChainStep.step_order"
    )


class PatchChainStep(Base):
    __tablename__ = "patch_chain_steps"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    chain_id: Mapped[str] = mapped_column(String(32), ForeignKey("patch_chains.id", ondelete="CASCADE"), index=True)
    step_order: Mapped[int] = mapped_column(Integer)
    target_version: Mapped[str] = mapped_column(String(64))  # e.g. R22
    artifact_id: Mapped[str] = mapped_column(String(32), ForeignKey("artifacts.id", ondelete="RESTRICT"))
    install_args: Mapped[str] = mapped_column(String(512), default="REINSTALL=ALL REINSTALLMODE=omus /qn /norestart")

    chain: Mapped[PatchChain] = relationship(back_populates="steps")
    artifact: Mapped[Artifact] = relationship()


class JobTemplate(Base):
    __tablename__ = "job_templates"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(String(256), default="")
    job_type: Mapped[str] = mapped_column(String(32))  # inventory | os_update | package | patch_chain | script
    os_filter: Mapped[str] = mapped_column(String(16), default="any")  # any | windows | linux
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    snapshot_before_run: Mapped[bool] = mapped_column(Boolean, default=False)
    snapshot_retention: Mapped[int] = mapped_column(Integer, default=2)
    rollout_strategy: Mapped[str] = mapped_column(String(16), default="parallel")  # parallel | serial | canary
    max_concurrency: Mapped[int] = mapped_column(Integer, default=4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Schedule(Base):
    __tablename__ = "schedules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    job_template_id: Mapped[str] = mapped_column(String(32), ForeignKey("job_templates.id", ondelete="CASCADE"))
    target_selector: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    cron_expr: Mapped[str] = mapped_column(String(64))
    timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    job_template: Mapped[JobTemplate] = relationship()


class JobRun(Base):
    __tablename__ = "job_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    job_template_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("job_templates.id", ondelete="SET NULL"), nullable=True
    )
    job_name: Mapped[str] = mapped_column(String(128), default="Ad-hoc Run")
    job_type: Mapped[str] = mapped_column(String(32), default="script")
    triggered_by: Mapped[str] = mapped_column(String(64), default="operator")
    rollout_strategy: Mapped[str] = mapped_column(String(16), default="parallel")
    status: Mapped[str] = mapped_column(
        String(32), default="queued", index=True
    )  # queued | running | paused_canary | succeeded | partial | failed | cancelled
    config_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    results: Mapped[list[HostRunResult]] = relationship(back_populates="job_run", cascade="all, delete-orphan")


class HostRunResult(Base):
    __tablename__ = "host_run_results"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    job_run_id: Mapped[str] = mapped_column(String(32), ForeignKey("job_runs.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    hostname: Mapped[str] = mapped_column(String(255))
    transport_used: Mapped[str] = mapped_column(String(32), default="ssh")  # ssh | agent | federation
    status: Mapped[str] = mapped_column(
        String(32), default="pending"
    )  # pending | queued_offline | running | succeeded | failed | skipped
    credential_used: Mapped[str] = mapped_column(String(256), default="")
    snapshot_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rebooted: Mapped[bool] = mapped_column(Boolean, default=False)
    stdout_log: Mapped[str] = mapped_column(Text, default="")
    stderr_log: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    job_run: Mapped[JobRun] = relationship(back_populates="results")


class ApiToken(Base):
    """Scoped Bearer tokens for AI Agents (MCP/REST), Command Center, and automation."""

    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(String(256), default="")
    token_prefix: Mapped[str] = mapped_column(String(24))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["fleet:read"])
    approval_scopes: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["fleet:run", "fleet:breakglass"])
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PendingApproval(Base):
    """Human-in-the-loop approval gate for AI Agent / API mutating requests."""

    __tablename__ = "pending_approvals"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    token_name: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64))
    required_scope: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)  # pending | executed | rejected | failed
    decision_note: Mapped[str] = mapped_column(Text, default="")
    result_summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AlertChannel(Base):
    """Extensible notification channel (Telegram, Email, Webhook, and future providers)."""

    __tablename__ = "alert_channels"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)  # telegram | email | webhook
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    encrypted_secrets: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    events: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["job_failed", "host_key_changed", "approval_pending"]
    )
    quiet_hours_start: Mapped[str] = mapped_column(String(8), default="")
    quiet_hours_end: Mapped[str] = mapped_column(String(8), default="")
    quiet_hours_tz: Mapped[str] = mapped_column(String(64), default="UTC")
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_status: Mapped[str] = mapped_column(String(256), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class CustomProbe(Base):
    """User-defined custom PowerShell/Bash fact probe executed during inventory scans."""

    __tablename__ = "custom_probes"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    os_family: Mapped[str] = mapped_column(String(16), default="any")  # windows | linux | any
    description: Mapped[str] = mapped_column(String(256), default="")
    script: Mapped[str] = mapped_column(Text, default="")
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class User(Base):
    """Local / SSO user account with role-based access control (admin | operator | viewer)."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(Text, default="")
    role: Mapped[str] = mapped_column(String(16), default="operator")  # admin | operator | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    session_version: Mapped[int] = mapped_column(Integer, default=1)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class FleetMetricSample(Base):
    """Periodic fleet compliance & health snapshot for dashboard trend charts."""

    __tablename__ = "fleet_metric_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sampled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    total_hosts: Mapped[int] = mapped_column(Integer, default=0)
    compliant_hosts: Mapped[int] = mapped_column(Integer, default=0)
    pending_updates_total: Mapped[int] = mapped_column(Integer, default=0)
    reboot_required_count: Mapped[int] = mapped_column(Integer, default=0)
    offline_count: Mapped[int] = mapped_column(Integer, default=0)
    compliance_pct: Mapped[int] = mapped_column(Integer, default=100)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(256), default="")
    status: Mapped[str] = mapped_column(String(32), default="ok")
    summary: Mapped[str] = mapped_column(Text, default="")
