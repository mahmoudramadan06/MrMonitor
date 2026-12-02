"""In-memory latest state for every device — the live view never reads the DB."""
from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

MAX_SERIES_POINTS = 720  # 1 h at 5 s; charts downsample further client-side


class DeviceState:
    __slots__ = ("device_id", "metrics", "agent", "received_at", "seq", "boot_id", "announced",
                 "series", "last_hello", "ip_address", "status")

    def __init__(self, device_id: str) -> None:
        self.device_id = device_id
        self.metrics: dict[str, Any] = {}
        self.agent: dict[str, Any] = {}
        self.received_at: datetime | None = None
        self.seq: int = -1
        self.boot_id: str | None = None
        self.announced: str | None = None
        self.status: str = "unknown"
        self.ip_address: str | None = None
        self.last_hello: datetime | None = None
        self.series: deque[dict[str, Any]] = deque(maxlen=MAX_SERIES_POINTS)

    def as_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "metrics": self.metrics,
            "agent": self.agent,
            "received_at": self.received_at.isoformat() if self.received_at else None,
            "seq": self.seq,
            "boot_id": self.boot_id,
            "announced": self.announced,
            "status": self.status,
            "ip_address": self.ip_address,
        }


class LiveStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._devices: dict[str, DeviceState] = {}
        self._dedupe: dict[str, set[tuple[str, int]]] = {}

    def get(self, device_id: str) -> DeviceState:
        with self._lock:
            state = self._devices.get(device_id)
            if state is None:
                state = DeviceState(device_id)
                self._devices[device_id] = state
            return state

    def peek(self, device_id: str) -> DeviceState | None:
        with self._lock:
            return self._devices.get(device_id)

    def all(self) -> dict[str, DeviceState]:
        with self._lock:
            return dict(self._devices)

    def is_duplicate(self, device_id: str, boot_id: str | None, seq: int) -> bool:
        key = (boot_id or "", seq)
        with self._lock:
            seen = self._dedupe.setdefault(device_id, set())
            if key in seen:
                return True
            seen.add(key)
            if len(seen) > 5000:
                # keep it bounded: drop the oldest half (set has no order; rebuild from max seq)
                cutoff = max(0, seq - 2500)
                self._dedupe[device_id] = {k for k in seen if k[1] >= cutoff}
            return False

    def apply_heartbeat(self, device_id: str, payload: dict[str, Any], received_at: datetime,
                        seq: int, boot_id: str | None) -> None:
        with self._lock:
            state = self.get(device_id)
            if boot_id and state.boot_id and boot_id != state.boot_id:
                # Agent restarted: sequence numbers restart, series keeps continuity.
                state.series.clear()
            state.boot_id = boot_id or state.boot_id
            state.seq = max(seq, state.seq) if (boot_id == state.boot_id) else seq
            state.metrics = payload.get("metrics", {})
            state.agent = payload.get("agent", {})
            state.received_at = received_at
            state.announced = None
            cpu = _metric_value(payload, "cpu", "percent")
            ram = _metric_value(payload, "memory", "percent")
            disk = _worst_disk(payload)
            net = payload.get("metrics", {}).get("network", {}).get("data") or {}
            state.series.append(
                {
                    "t": received_at.isoformat(),
                    "cpu": cpu,
                    "ram": ram,
                    "disk": disk,
                    "rx": net.get("rx_bps"),
                    "tx": net.get("tx_bps"),
                }
            )

    def mark_announced(self, device_id: str, announced: str) -> None:
        with self._lock:
            self.get(device_id).announced = announced


def _metric_value(payload: dict[str, Any], key: str, field: str) -> float | None:
    collector = payload.get("metrics", {}).get(key) or {}
    if collector.get("status") != "ok" or not isinstance(collector.get("data"), dict):
        return None
    value = collector["data"].get(field)
    return float(value) if isinstance(value, (int, float)) else None


def _worst_disk(payload: dict[str, Any]) -> float | None:
    collector = payload.get("metrics", {}).get("disk") or {}
    if collector.get("status") != "ok":
        return None
    volumes = (collector.get("data") or {}).get("volumes") or []
    values = [float(v.get("percent")) for v in volumes if isinstance(v.get("percent"), (int, float))]
    return max(values) if values else None
