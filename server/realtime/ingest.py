"""Ingest pipeline: validate -> dedupe -> live state -> batched DB write -> rules."""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import insert
from sqlalchemy.orm import Session

from ..config import MAX_INGEST_BATCH, RAW_RETENTION_H
from ..db import (Device, DeviceEvent, InventorySnapshot, MetricSample, SessionLocal,
                  UpdatesSnapshot, utcnow)
from .hub import DashboardHub
from .state import LiveStore

log = logging.getLogger("sme.ingest")

SUPPORTED_PROTOCOL_VERSIONS = {1}
EVENT_TYPES = {
    "boot", "shutdown", "sleeping", "resumed", "unexpected_shutdown", "logon", "logoff",
    "usb_inserted", "usb_removed", "usb_copy_summary", "service_changed", "agent_started", "agent_stopped",
    "collector_failure", "buffer_dropped",
    "file_created", "file_modified", "file_deleted", "file_audit_overflow",
    "rdp_logon", "logon_failed", "log_cleared", "canary_tripped", "mass_file_change",
}


BACKPRESSURE_S = 5.0


class ValidationError(Exception):
    pass


def validate_envelope(env: dict[str, Any]) -> None:
    required = ("protocol_version", "device_id", "boot_id", "seq", "agent_ts", "type", "payload")
    for key in required:
        if key not in env:
            raise ValidationError(f"missing field: {key}")
    if env["protocol_version"] not in SUPPORTED_PROTOCOL_VERSIONS:
        raise ValidationError("protocol_unsupported")
    if env["type"] not in {"hello", "heartbeat", "event", "command_result", "backlog_info"}:
        raise ValidationError(f"unknown type: {env['type']}")
    if not isinstance(env["seq"], int):
        raise ValidationError("seq must be int")
    if not isinstance(env["payload"], dict):
        raise ValidationError("payload must be object")


class IngestPipeline:
    """Writes are batched: one commit per second, bounded queue, metrics dropped first."""

    def __init__(self, store: LiveStore, hub: DashboardHub, alerts: Any = None) -> None:
        self.store = store
        self.hub = hub
        self.alerts = alerts
        self._queue: asyncio.Queue[tuple[str, dict[str, Any], datetime]] = asyncio.Queue(maxsize=20000)
        self._writer_task: asyncio.Task | None = None
        self._flusher_task: asyncio.Task | None = None
        self.dropped = 0
        self.accepted = 0
        self.duplicates = 0

    async def start(self) -> None:
        self._writer_task = asyncio.create_task(self._writer_loop(), name="ingest-writer")
        self._flusher_task = asyncio.create_task(self._retention_loop(), name="ingest-retention")

    async def stop(self) -> None:
        for task in (self._writer_task, self._flusher_task):
            if task:
                task.cancel()

    def lag(self, now: datetime | None = None) -> tuple[int, float]:
        """(queue depth, age in seconds of the oldest queued row). Rows carry their receive time."""
        now = now or utcnow()
        depth = self._queue.qsize()
        if not depth:
            return 0, 0.0
        try:
            oldest = self._queue._queue[0][2]            # asyncio.Queue keeps a deque; peek, never pop
            if oldest.tzinfo is None:
                oldest = oldest.replace(tzinfo=timezone.utc)
            return depth, max(0.0, (now - oldest).total_seconds())
        except (IndexError, AttributeError, TypeError):
            return depth, 0.0

    async def _enqueue(self, kind: str, row: dict[str, Any], received_at: datetime) -> None:
        """Queue a row for the batch writer. When the queue is full the caller waits (up to
        BACKPRESSURE_S), which stops reading that agent's socket so TCP slows the agent down; only
        a row that still cannot be queued after the wait is dropped and counted."""
        item = (kind, row, received_at)
        try:
            self._queue.put_nowait(item)
            return
        except asyncio.QueueFull:
            pass
        try:
            await asyncio.wait_for(self._queue.put(item), timeout=BACKPRESSURE_S)
        except asyncio.TimeoutError:
            self.dropped += 1
            log.warning("ingest queue full for %.0f s, dropped %s row", BACKPRESSURE_S, kind)

    async def handle(self, device: Device, env: dict[str, Any], received_at: datetime | None = None) -> str:
        validate_envelope(env)
        received_at = received_at or utcnow()
        device_id = device.id
        if env["device_id"] != device_id:
            raise ValidationError("device_id mismatch")

        if self.store.is_duplicate(device_id, env.get("boot_id"), env["seq"]):
            self.duplicates += 1
            return "duplicate"

        msg_type = env["type"]
        payload = env["payload"]
        self.accepted += 1

        if msg_type == "heartbeat":
            self.store.apply_heartbeat(device_id, payload, received_at, env["seq"], env.get("boot_id"))
            row = _metric_row(device_id, env, payload, received_at)
            if row is not None:
                await self._enqueue("metric", row, received_at)
            await self._maybe_persist_slow(device_id, payload, received_at)
            await self.hub.broadcast(
                {"type": "device_update", "device": self._live_dict(device_id)}
            )
            if self.alerts is not None:
                await self.alerts.evaluate_metrics(device, payload)

        elif msg_type == "hello":
            state = self.store.get(device_id)
            state.last_hello = received_at
            ips = payload.get("ip_addresses") or []
            if ips:
                state.ip_address = ips[0]
            self.store.apply_heartbeat(device_id, payload, received_at, env["seq"], env.get("boot_id"))
            await self.hub.broadcast({"type": "device_update", "device": self._live_dict(device_id)})

        elif msg_type == "event":
            event_type = payload.get("event_type", "unknown")
            if event_type not in EVENT_TYPES:
                raise ValidationError(f"unknown event_type: {event_type}")
            if event_type in {"shutdown", "sleeping"}:
                self.store.mark_announced(device_id, event_type)
            elif event_type in {"boot", "resumed", "agent_started"}:
                self.store.mark_announced(device_id, None)
            event_row = {
                "device_id": device_id,
                "event_type": event_type,
                "severity": payload.get("severity", "info"),
                "ts": _parse_ts(payload.get("event_ts")) or received_at,
                "data": payload.get("data") or {},
            }
            await self._enqueue("event", event_row, received_at)
            if event_type in {"logon", "rdp_logon"}:
                # spec §9: a logon after shift end marks the device overtime automatically
                from ..scheduler.overtime import auto_until
                from ..scheduler.schedule import load_schedule
                session = SessionLocal()
                try:
                    schedule = load_schedule(session, device)
                except Exception:  # noqa: BLE001 - fall back to defaults, never drop the event
                    schedule = None
                finally:
                    session.close()
                until = auto_until(event_row["ts"], device.type, schedule)
                if until is not None:
                    await self._enqueue("overtime", {"device_id": device_id, "until": until}, received_at)
            await self.hub.broadcast({"type": "event", "event": event_row | {"ts": event_row["ts"].isoformat()}})
            if self.alerts is not None:
                await self.alerts.evaluate_event(device, event_row)

        return "accepted"

    async def _maybe_persist_slow(self, device_id: str, payload: dict[str, Any], received_at: datetime) -> None:
        """Full inventory/updates payloads (not the unchanged-marker) become snapshot rows."""
        metrics = payload.get("metrics") or {}
        inv = metrics.get("inventory")
        if isinstance(inv, dict) and inv.get("status") == "ok" and inv.get("data") and inv.get("hash"):
            d = inv["data"]
            await self._enqueue("inventory", {
                "device_id": device_id,
                "collected_at": _parse_ts(inv.get("collected_at")) or received_at,
                "content_hash": str(inv["hash"]),
                "hardware": d.get("hardware") or {},
                "software": d.get("software") or [],
                "software_count": int(d.get("software_count") or 0),
                "overflow": int(d.get("overflow") or 0),
                "skipped_update_entries": int(d.get("skipped_update_entries") or 0),
            }, received_at)
        upd = metrics.get("updates")
        if isinstance(upd, dict) and upd.get("status") == "ok" and upd.get("data") and upd.get("hash"):
            d = upd["data"]
            await self._enqueue("updates", {
                "device_id": device_id,
                "collected_at": _parse_ts(upd.get("collected_at")) or received_at,
                "content_hash": str(upd["hash"]),
                "pending_count": int(d.get("pending_count") or 0),
                "updates": d.get("updates") or [],
                "management": d.get("management") or {},
                "overflow": int(d.get("overflow") or 0),
                "search_duration_s": d.get("search_duration_s"),
            }, received_at)

    def _live_dict(self, device_id: str) -> dict[str, Any]:
        state = self.store.peek(device_id)
        return state.as_dict() if state else {"device_id": device_id}

    async def _writer_loop(self) -> None:
        batch: list[tuple[str, dict[str, Any], datetime]] = []
        while True:
            try:
                item = await asyncio.wait_for(self._queue.get(), timeout=1.0)
                batch.append(item)
                while len(batch) < 2000:
                    try:
                        batch.append(self._queue.get_nowait())
                    except asyncio.QueueEmpty:
                        break
            except asyncio.TimeoutError:
                pass
            if batch:
                await asyncio.get_running_loop().run_in_executor(None, self._flush, batch)
                batch = []

    def _flush(self, batch: list[tuple[str, dict[str, Any], datetime]]) -> None:
        session: Session = SessionLocal()
        try:
            metric_rows = [row for kind, row, _ in batch if kind == "metric"]
            if metric_rows:
                session.execute(insert(MetricSample), metric_rows)     # one bulk insert, not one ORM object per row
            for kind, row, _ in batch:
                if kind == "metric":
                    continue
                elif kind == "event":
                    session.add(DeviceEvent(**row))
                elif kind == "inventory":
                    _persist_inventory(session, row)
                elif kind == "updates":
                    _persist_updates(session, row)
                elif kind == "overtime":
                    _persist_overtime(session, row)
            session.commit()
        except Exception:
            session.rollback()
            log.exception("batch write failed (%d rows)", len(batch))
        finally:
            session.close()

    async def _retention_loop(self) -> None:
        from datetime import timedelta

        while True:
            await asyncio.sleep(600)
            try:
                await asyncio.get_running_loop().run_in_executor(None, self._apply_retention)
            except Exception:
                log.exception("retention failed")

    def _apply_retention(self) -> None:
        from ..rollup import apply_retention

        session = SessionLocal()
        try:
            apply_retention(session)
        finally:
            session.close()


def _persist_overtime(session: Session, row: dict[str, Any]) -> None:
    """Apply an automatic overtime mark and record it as an event for the audit trail."""
    from ..scheduler.overtime import mark

    device = session.get(Device, row["device_id"])
    if device is None:
        return
    before = device.overtime_until
    until = mark(device, row["until"])
    if before is None or until != before:
        session.add(DeviceEvent(device_id=device.id, event_type="overtime_marked", severity="info",
                                ts=utcnow(), data={"until": until.isoformat(), "source": "auto_logon"}))


def _persist_inventory(session: Session, row: dict[str, Any]) -> None:
    """Store a new inventory snapshot when the content changed; diff software against
    the previous snapshot and record install/remove events. Backlog replays of the
    same hash are dropped here, never stored twice."""
    prev = (session.query(InventorySnapshot)
            .filter(InventorySnapshot.device_id == row["device_id"])
            .order_by(InventorySnapshot.id.desc()).first())
    if prev and prev.content_hash == row["content_hash"]:
        return
    if prev and prev.software is not None:
        diff = _diff_software(prev.software or [], row["software"] or [])
        for item in diff["installed"][:50]:
            session.add(DeviceEvent(
                device_id=row["device_id"], event_type="software_installed", severity="info",
                ts=row["collected_at"] or utcnow(),
                data={"name": item.get("name"), "version": item.get("version"),
                      "publisher": item.get("publisher")}))
        for item in diff["removed"][:50]:
            session.add(DeviceEvent(
                device_id=row["device_id"], event_type="software_removed", severity="info",
                ts=row["collected_at"] or utcnow(),
                data={"name": item.get("name"), "version": item.get("version"),
                      "publisher": item.get("publisher")}))
        if len(diff["installed"]) > 50 or len(diff["removed"]) > 50:
            session.add(DeviceEvent(
                device_id=row["device_id"], event_type="software_removed", severity="warning",
                ts=row["collected_at"] or utcnow(),
                data={"note": "software diff overflow: event list truncated",
                      "installed_total": len(diff["installed"]),
                      "removed_total": len(diff["removed"])}))
    session.add(InventorySnapshot(**row))
    _sync_device_software(session, row["device_id"], row["software"] or [])


def _sync_device_software(session: Session, device_id: str, software: list[Any]) -> None:
    """Rebuild the searchable per-device software table from the newest snapshot (P7)."""
    from ..db import DeviceSoftware
    session.query(DeviceSoftware).filter(DeviceSoftware.device_id == device_id).delete(synchronize_session=False)
    seen: set[tuple[str, str]] = set()
    for item in software:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        name, ver = str(item["name"])[:256], str(item.get("version") or "")[:64]
        if (name.lower(), ver) in seen:
            continue
        seen.add((name.lower(), ver))
        session.add(DeviceSoftware(device_id=device_id, name=name, version=ver or None,
                                   publisher=(str(item["publisher"])[:256] if item.get("publisher") else None)))


def _persist_updates(session: Session, row: dict[str, Any]) -> None:
    prev = (session.query(UpdatesSnapshot)
            .filter(UpdatesSnapshot.device_id == row["device_id"])
            .order_by(UpdatesSnapshot.id.desc()).first())
    if prev and prev.content_hash == row["content_hash"]:
        return
    session.add(UpdatesSnapshot(**row))


def _diff_software(old: list[Any], new: list[Any]) -> dict[str, list[Any]]:
    def key(s: Any) -> tuple[str, str]:
        return (str((s or {}).get("name", "")).lower(), str((s or {}).get("version", "")))
    old_map = {key(s): s for s in old if isinstance(s, dict)}
    new_map = {key(s): s for s in new if isinstance(s, dict)}
    return {"installed": [new_map[k] for k in sorted(new_map.keys() - old_map.keys())],
            "removed": [old_map[k] for k in sorted(old_map.keys() - new_map.keys())]}


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _metric_row(device_id: str, env: dict[str, Any], payload: dict[str, Any], received_at: datetime) -> dict[str, Any] | None:
    metrics = payload.get("metrics") or {}
    if not metrics:
        return None
    cpu = _value(metrics, "cpu", "percent")
    ram = _value(metrics, "memory", "percent")
    disk = None
    disk_collector = metrics.get("disk") or {}
    if disk_collector.get("status") == "ok":
        volumes = (disk_collector.get("data") or {}).get("volumes") or []
        percents = [float(v["percent"]) for v in volumes if isinstance(v.get("percent"), (int, float))]
        disk = max(percents) if percents else None
    net = (metrics.get("network") or {}).get("data") or {}
    return {
        "device_id": device_id,
        "boot_id": env.get("boot_id"),
        "seq": env["seq"],
        "ts": _parse_ts(env.get("agent_ts")) or received_at,
        "received_at": received_at,
        "cpu": cpu,
        "ram": ram,
        "disk": disk,
        "net_rx": net.get("rx_bps"),
        "net_tx": net.get("tx_bps"),
        "payload": payload,
    }


def _value(metrics: dict[str, Any], key: str, field: str) -> float | None:
    collector = metrics.get(key) or {}
    if collector.get("status") != "ok":
        return None
    data = collector.get("data") or {}
    value = data.get(field)
    return float(value) if isinstance(value, (int, float)) else None
