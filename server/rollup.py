"""Rollups + tiered retention: raw samples (48 h) -> 5-minute buckets (90 d).

Rollup runs BEFORE raw rows are deleted, and only over complete buckets older than
the raw cutoff, so a bucket is never summarised from partial data. Re-running is
safe: existing (device, bucket) rows are left alone.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.orm import Session

from .config import RAW_RETENTION_H, ROLLUP_RETENTION_D
from .db import Alert, Command, DeviceEvent, MetricRollup, MetricSample

BUCKET_S = 300


def _bucket_start(ts: datetime) -> datetime:
    ts = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - epoch % BUCKET_S, tz=timezone.utc)


def _avg(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 3) if values else None


def _max(values: list[float]) -> float | None:
    return max(values) if values else None


def rollup_before(session: Session, cutoff: datetime) -> int:
    """Aggregate raw rows older than `cutoff` (floored to a bucket edge) into 5m rows.
    Returns the number of buckets created."""
    edge = _bucket_start(cutoff)
    rows = (session.query(MetricSample).filter(MetricSample.ts < edge)
            .order_by(MetricSample.device_id, MetricSample.ts).all())
    groups: dict[tuple[str, datetime], list[MetricSample]] = {}
    for row in rows:
        groups.setdefault((row.device_id, _bucket_start(row.ts)), []).append(row)
    if not groups:
        return 0
    existing = {(r.device_id, _bucket_start(r.bucket)) for r in
                session.query(MetricRollup.device_id, MetricRollup.bucket)
                .filter(MetricRollup.bucket.in_({b for _, b in groups}))}
    created = 0
    for (device_id, bucket), items in groups.items():
        if (device_id, bucket) in existing:
            continue

        def col(name: str) -> list[float]:
            return [getattr(i, name) for i in items if getattr(i, name) is not None]

        session.add(MetricRollup(
            device_id=device_id, bucket=bucket, samples=len(items),
            cpu_avg=_avg(col("cpu")), cpu_max=_max(col("cpu")),
            ram_avg=_avg(col("ram")), ram_max=_max(col("ram")),
            disk_max=_max(col("disk")),
            net_rx_avg=_avg(col("net_rx")), net_tx_avg=_avg(col("net_tx"))))
        created += 1
    session.flush()
    return created


def apply_retention(session: Session, now: datetime | None = None) -> dict[str, int]:
    """Roll up, then prune raw rows past RAW_RETENTION_H and rollups past ROLLUP_RETENTION_D."""
    now = now or datetime.now(timezone.utc)
    raw_cutoff = now - timedelta(hours=RAW_RETENTION_H)
    buckets = rollup_before(session, raw_cutoff)
    edge = _bucket_start(raw_cutoff)
    # only rows inside buckets that were summarised are deleted
    raw = session.execute(delete(MetricSample).where(MetricSample.ts < edge),
                         execution_options={"synchronize_session": False}).rowcount or 0
    old = session.execute(delete(MetricRollup).where(
        MetricRollup.bucket < now - timedelta(days=ROLLUP_RETENTION_D)),
        execution_options={"synchronize_session": False}).rowcount or 0
    # Spec §12.12: file/USB/login activity is personal data, so it is kept only for a set time.
    # events_retention_days = 0 keeps everything. The audit log is never touched here.
    from .settings import get_thresholds
    days = int(get_thresholds(session).get("events_retention_days", 0) or 0)
    events = 0
    if days > 0:
        events = session.execute(delete(DeviceEvent).where(DeviceEvent.ts < now - timedelta(days=days)),
                                 execution_options={"synchronize_session": False}).rowcount or 0
    # Closed history only: resolved alerts and finished commands. Open alerts, pending commands and
    # the audit log are never touched. 0 = keep forever (the default, so nothing is deleted unasked).
    h_days = int(get_thresholds(session).get("history_retention_days", 0) or 0)
    alerts_deleted = commands_deleted = 0
    if h_days > 0:
        cut = now - timedelta(days=h_days)
        alerts_deleted = session.execute(delete(Alert).where(Alert.state == "resolved", Alert.resolved_at < cut),
                                         execution_options={"synchronize_session": False}).rowcount or 0
        commands_deleted = session.execute(
            delete(Command).where(Command.status.in_(("done", "failed", "expired", "rejected")),
                                  Command.issued_at < cut),
            execution_options={"synchronize_session": False}).rowcount or 0
    # Old inventory / update snapshots: the newest one per device is always kept (the diff and the
    # posture score read it); older ones go after snapshot_retention_days. 0 = keep all.
    snap_days = int(get_thresholds(session).get("snapshot_retention_days", 0) or 0)
    snaps = 0
    if snap_days > 0:
        from sqlalchemy import func, select

        from .db import InventorySnapshot, UpdatesSnapshot
        cut = now - timedelta(days=snap_days)
        for model in (InventorySnapshot, UpdatesSnapshot):
            newest = select(func.max(model.id)).group_by(model.device_id)
            snaps += session.execute(
                delete(model).where(model.received_at < cut, model.id.not_in(newest)),
                execution_options={"synchronize_session": False}).rowcount or 0
    session.commit()
    return {"snapshots_deleted": snaps, "buckets_created": buckets, "raw_deleted": raw, "rollups_deleted": old, "events_deleted": events,
            "alerts_deleted": alerts_deleted, "commands_deleted": commands_deleted}
