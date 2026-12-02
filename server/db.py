"""SQLAlchemy models (portable SQLite/PostgreSQL) + session factory."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import DB_URL


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="admin")
    permissions: Mapped[str] = mapped_column(Text, default="{}")  # JSON flag overrides
    totp_secret: Mapped[str | None] = mapped_column(Text, nullable=True)  # Fernet-encrypted
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeviceGroup(Base):
    __tablename__ = "device_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    type: Mapped[str] = mapped_column(String(8), default="user")  # server | user
    group_name: Mapped[str] = mapped_column(String(64), default="Ungrouped")
    os: Mapped[str | None] = mapped_column(String(32), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    arch: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    hw_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    token_hash: Mapped[str] = mapped_column(String(128), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    status_since: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    maintenance_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    overtime_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # spec §9
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    boot_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_seq: Mapped[int] = mapped_column(Integer, default=-1)


class EnrollmentCode(Base):
    __tablename__ = "enrollment_codes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    group_name: Mapped[str] = mapped_column(String(64), default="Ungrouped")
    device_type: Mapped[str] = mapped_column(String(8), default="user")
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_device: Mapped[str | None] = mapped_column(String(36), nullable=True)


class ReportJob(Base):
    """A PDF report built in the background; the file lives under DATA_DIR/reports."""
    __tablename__ = "report_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner: Mapped[str] = mapped_column(String(64), index=True)
    params: Mapped[dict[str, Any]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)  # queued/running/done/failed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)


class MetricRollup(Base):
    """5-minute aggregate of metrics_raw, kept long after the raw rows are pruned."""
    __tablename__ = "metrics_rollup_5m"
    __table_args__ = (UniqueConstraint("device_id", "bucket", name="uq_rollup_device_bucket"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)  # bucket start (UTC)
    samples: Mapped[int] = mapped_column(Integer, default=0)
    cpu_avg: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    ram_avg: Mapped[float | None] = mapped_column(Float, nullable=True)
    ram_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    net_rx_avg: Mapped[float | None] = mapped_column(Float, nullable=True)
    net_tx_avg: Mapped[float | None] = mapped_column(Float, nullable=True)


class MetricSample(Base):
    __tablename__ = "metrics_raw"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    boot_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)      # agent time
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    cpu: Mapped[float | None] = mapped_column(Float, nullable=True)
    ram: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk: Mapped[float | None] = mapped_column(Float, nullable=True)               # worst volume used %
    net_rx: Mapped[float | None] = mapped_column(Float, nullable=True)
    net_tx: Mapped[float | None] = mapped_column(Float, nullable=True)
    payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    __table_args__ = (Index("ix_metrics_device_ts", "device_id", "ts"),)


class ScheduleOverride(Base):
    """Per-device or per-group shift override (spec §9). Any NULL field falls back to the global
    schedule, so an override can change just the shift end without restating the work week."""
    __tablename__ = "schedule_overrides"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope_type: Mapped[str] = mapped_column(String(8))          # device | group
    scope_key: Mapped[str] = mapped_column(String(255))         # device id or group name
    workdays: Mapped[str | None] = mapped_column(String(64), nullable=True)
    start: Mapped[str | None] = mapped_column(String(5), nullable=True)
    end: Mapped[str | None] = mapped_column(String(5), nullable=True)
    holidays: Mapped[str | None] = mapped_column(Text, nullable=True)   # JSON array of dates
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("scope_type", "scope_key", name="uq_schedule_scope"),)


class ListenerBaseline(Base):
    """The set of listening ports first seen on a device (spec §9 new-listener rule).
    Persisted so a server restart does not silently re-learn and then re-alert every port."""
    __tablename__ = "listener_baselines"
    device_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    ports: Mapped[list[int]] = mapped_column(JSON, default=list)
    learned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DeviceEvent(Base):
    __tablename__ = "device_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    event_type: Mapped[str] = mapped_column(String(48), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    data: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class InventorySnapshot(Base):
    """Latest + historical hardware/software inventory per device (Phase 6)."""
    __tablename__ = "inventory_snapshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    content_hash: Mapped[str] = mapped_column(String(32))
    hardware: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    software: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    software_count: Mapped[int] = mapped_column(Integer, default=0)
    overflow: Mapped[int] = mapped_column(Integer, default=0)          # rows that did not fit the payload
    skipped_update_entries: Mapped[int] = mapped_column(Integer, default=0)


class UpdatesSnapshot(Base):
    """Latest pending-Windows-updates picture per device (Phase 6)."""
    __tablename__ = "updates_snapshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    content_hash: Mapped[str] = mapped_column(String(32))
    pending_count: Mapped[int] = mapped_column(Integer, default=0)
    updates: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    management: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    overflow: Mapped[int] = mapped_column(Integer, default=0)
    search_duration_s: Mapped[float | None] = mapped_column(Float, nullable=True)


class PostureScore(Base):
    """History of the per-device security posture score (spec 20.2). A row is written when the result
    changes, and at least every 6 hours, so the trend can be charted without one row per tick."""
    __tablename__ = "posture_scores"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)         # None = nothing could be evaluated
    coverage: Mapped[float] = mapped_column(Float, default=0.0)               # % of applicable checks that were known
    categories: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    checks: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    deductions: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)


class Command(Base):
    __tablename__ = "commands"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    type: Mapped[str] = mapped_column(String(48))
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|sent|acked|done|failed|expired|rejected
    issued_by: Mapped[str] = mapped_column(String(64), default="system")
    source: Mapped[str] = mapped_column(String(16), default="dashboard")
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    nonce: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(Text)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    rule: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="warning")
    state: Mapped[str] = mapped_column(String(16), default="open")  # open|ack|resolved
    dedupe_key: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    message: Mapped[str] = mapped_column(Text, default="")
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Delivery bookkeeping: NULL last_notified_at = nothing sent yet (deferred by quiet hours).
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notify_count: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (Index("ix_alerts_state", "state"), Index("ix_alerts_severity", "severity"),
                      Index("ix_alerts_opened_at", "opened_at"))


class Digest(Base):
    __tablename__ = "digests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    local_date: Mapped[str] = mapped_column(String(10), unique=True)   # Cairo date it belongs to: idempotency key
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    delayed: Mapped[bool] = mapped_column(Boolean, default=False)
    all_clear: Mapped[bool] = mapped_column(Boolean, default=False)
    body: Mapped[str] = mapped_column(Text)
    delivery: Mapped[str] = mapped_column(Text, default="{}")


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    actor_type: Mapped[str] = mapped_column(String(16), default="user")
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str | None] = mapped_column(String(128), nullable=True)
    params: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    result: Mapped[str] = mapped_column(String(32), default="ok")
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (Index("ix_audit_actor", "actor"), Index("ix_audit_action", "action"))


engine = create_engine(
    DB_URL,
    future=True,
    connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {},
    pool_pre_ping=True,
    # A request can hold one session while a dependency opens another, and the threadpool runs
    # 40 handlers at once. With the default pool of 15 that deadlocked every worker until the
    # 30 s pool timeout (seen by scripts/chaos.py). Size the pool above worker threads x 2.
    pool_size=100,
    max_overflow=100,
    pool_timeout=30,
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, class_=Session)


if DB_URL.startswith("sqlite"):
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record) -> None:
        # busy_timeout and synchronous are PER-CONNECTION settings: setting them once
        # inside init_db() left every other pooled connection with the defaults, so a
        # locked database failed at once instead of waiting. journal_mode is a property
        # of the database file, so it is set once in init_db() instead.
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA busy_timeout=5000")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()


def init_db() -> None:
    if DB_URL.startswith("sqlite"):
        with engine.connect() as conn:
            from sqlalchemy import text

            conn.execute(text("PRAGMA journal_mode=WAL"))
    # Schema changes go through Alembic only (no create_all).
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import inspect

    alembic_cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(Path(__file__).resolve().parent.parent / "alembic"))
    existing = set(inspect(engine).get_table_names())
    if existing and "alembic_version" not in existing:
        # Database predates Alembic: its schema was created by create_all and matches
        # the initial migration, so stamp it instead of re-creating tables.
        command.stamp(alembic_cfg, "head")
    command.upgrade(alembic_cfg, "head")


def get_session() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def audit(
    session: Session,
    *,
    actor: str,
    actor_type: str,
    action: str,
    target: str | None = None,
    params: dict[str, Any] | None = None,
    result: str = "ok",
    ip: str | None = None,
) -> None:
    session.add(
        AuditLog(
            actor=actor,
            actor_type=actor_type,
            action=action,
            target=target,
            params=params or {},
            result=result,
            ip=ip,
        )
    )


class DeviceSoftware(Base):
    """One row per installed program per device, rebuilt from the newest inventory snapshot (P7)."""
    __tablename__ = "device_software"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(36), index=True)
    name: Mapped[str] = mapped_column(String(256), index=True)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    publisher: Mapped[str | None] = mapped_column(String(256), nullable=True)


class NetworkNeighbor(Base):
    """A MAC address seen in an agent's ARP table on an approved subnet (proposal P8)."""
    __tablename__ = "network_neighbors"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), unique=True)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_sighting: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    sightings: Mapped[int] = mapped_column(Integer, default=1)
    seen_by_device: Mapped[str | None] = mapped_column(String(36), nullable=True)
    enrolled_device_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class SavedSearch(Base):
    """A named fleet-search filter (P7)."""
    __tablename__ = "saved_searches"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(96))
    owner: Mapped[str] = mapped_column(String(64), index=True)
    filter_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
