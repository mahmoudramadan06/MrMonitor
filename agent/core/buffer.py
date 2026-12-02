"""Bounded SQLite WAL offline buffer: 24 h / 50 MB cap, events never dropped before metrics."""
from __future__ import annotations

import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("agent.buffer")

MAX_BYTES = 50 * 1024 * 1024
MAX_AGE_S = 24 * 3600
COMPACT_AFTER_S = 3600  # keep raw for 1 h, then 1-minute averages


class OfflineBuffer:
    def __init__(self, data_dir: str, max_bytes: int = MAX_BYTES) -> None:
        self.path = Path(data_dir) / "buffer.sqlite3"
        self.max_bytes = max_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.corruption_recovered = False
        # Set when writes/reads start failing (disk full, locked file): the agent keeps
        # running and reporting live data without local persistence until it recovers.
        self.broken: str | None = None
        try:
            self._open()
        except sqlite3.DatabaseError as exc:
            self._quarantine(exc)
            self._open()

    def _open(self) -> None:
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS pending (
                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                       kind TEXT NOT NULL,
                       ts REAL NOT NULL,
                       envelope TEXT NOT NULL
                   )"""
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS ix_pending_ts ON pending(ts)")
            self._conn.commit()
            if self._conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise sqlite3.DatabaseError("quick_check failed")
        except sqlite3.DatabaseError:
            self._conn.close()
            raise

    def _quarantine(self, exc: Exception) -> None:
        """Move a corrupt buffer aside (kept for diagnosis) and start a fresh one.
        The loss is logged loudly and flagged so the agent can tell the server."""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for suffix in ("", "-wal", "-shm"):
            src = Path(str(self.path) + suffix)
            if src.exists():
                try:
                    src.replace(Path(str(self.path) + f".corrupt-{stamp}" + suffix))
                except OSError:
                    src.unlink(missing_ok=True)
        self.corruption_recovered = True
        log.error("offline buffer corrupt (%s): quarantined, starting empty; buffered data lost", exc)

    def _mark_broken(self, exc: Exception) -> None:
        if self.broken is None:
            self.broken = f"{type(exc).__name__}: {exc}"
            log.error("offline buffer failing (%s); running without local persistence "
                      "until it recovers", exc)

    def _clear_broken(self) -> None:
        if self.broken is not None:
            log.info("offline buffer recovered")
            self.broken = None

    # ------------------------------------------------------------------ write
    def add(self, envelope: dict[str, Any], kind: str = "metric") -> int | None:
        """Store a message. Returns the row id, or None when the message was dropped."""
        if self._should_drop(kind):
            self.dropped_since_report = getattr(self, "dropped_since_report", 0) + 1
            log.warning("buffer full: dropped %s message (%d since last report)", kind, self.dropped_since_report)
            return None
        try:
            cur = self._conn.execute(
                "INSERT INTO pending(kind, ts, envelope) VALUES (?, ?, ?)",
                (kind, time.time(), json.dumps(envelope)),
            )
            self._conn.commit()
        except sqlite3.Error as exc:  # disk full, locked file: drop honestly, keep running
            self._mark_broken(exc)
            self.dropped_since_report = getattr(self, "dropped_since_report", 0) + 1
            return None
        self._clear_broken()
        return cur.lastrowid

    def take_dropped_count(self) -> int:
        """Dropped-message count since the last call; the agent reports it as an event."""
        n = getattr(self, "dropped_since_report", 0)
        self.dropped_since_report = 0
        return n

    def _should_drop(self, kind: str) -> bool:
        """Bounded buffer: evict oldest metrics first; events only as a last resort."""
        if self.size_bytes() < self.max_bytes:
            return False
        while self.size_bytes() >= self.max_bytes:
            removed = self._conn.execute(
                "DELETE FROM pending WHERE id IN (SELECT id FROM pending WHERE kind='metric' ORDER BY id LIMIT 100)"
            ).rowcount
            self._conn.commit()
            if removed == 0:
                break
            self.dropped_since_report = getattr(self, "dropped_since_report", 0) + removed
        if self.size_bytes() < self.max_bytes:
            return False
        if kind == "event":
            self._prune_oldest(50)
            return self.size_bytes() >= self.max_bytes
        return True  # a metric never displaces an event

    # ------------------------------------------------------------------ read
    def pending(self, limit: int = 200) -> list[tuple[int, dict[str, Any]]]:
        try:
            rows = self._conn.execute(
                "SELECT id, envelope FROM pending ORDER BY id LIMIT ?", (limit,)
            ).fetchall()
        except sqlite3.Error as exc:
            self._mark_broken(exc)
            return []
        return [(row[0], json.loads(row[1])) for row in rows]

    def count(self) -> int:
        try:
            return int(self._conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0])
        except sqlite3.Error as exc:
            self._mark_broken(exc)
            return 0

    def ack(self, ids: list[int]) -> None:
        if not ids:
            return
        try:
            self._conn.executemany("DELETE FROM pending WHERE id = ?", [(i,) for i in ids])
            self._conn.commit()
        except sqlite3.Error as exc:
            self._mark_broken(exc)

    def size_bytes(self) -> int:
        """Buffered payload bytes (sum of stored envelopes + per-row overhead)."""
        try:
            total, rows = self._conn.execute(
                "SELECT COALESCE(SUM(LENGTH(envelope)), 0), COUNT(*) FROM pending"
            ).fetchone()
            return int(total) + int(rows) * 64
        except sqlite3.Error as exc:
            self._mark_broken(exc)
            return 0

    # ------------------------------------------------------------------ maintenance
    def prune(self) -> dict[str, int]:
        """Enforce the age cap and compact metrics older than an hour to 1-minute averages."""
        try:
            cutoff = time.time() - MAX_AGE_S
            deleted = self._conn.execute("DELETE FROM pending WHERE ts < ?", (cutoff,)).rowcount
            self._conn.commit()
            compacted = self._compact()
        except sqlite3.Error as exc:
            self._mark_broken(exc)
            return {"deleted": 0, "compacted": 0}
        if deleted or compacted:
            log.info("buffer pruned: deleted=%s compacted=%s", deleted, compacted)
        return {"deleted": deleted, "compacted": compacted}

    def _compact(self) -> int:
        cutoff = time.time() - COMPACT_AFTER_S
        rows = self._conn.execute(
            "SELECT id, ts, envelope FROM pending WHERE kind='metric' AND ts < ? ORDER BY id", (cutoff,)
        ).fetchall()
        if len(rows) < 60:
            return 0
        buckets: dict[int, list[tuple[int, float, dict[str, Any]]]] = {}
        for row in rows:
            bucket = int(row[1] // 60)
            buckets.setdefault(bucket, []).append((row[0], row[1], json.loads(row[2])))
        removed = 0
        for bucket, items in buckets.items():
            if len(items) < 2:
                continue
            representative = items[-1][2]
            cpu_values = []
            ram_values = []
            for _, _, env in items:
                metrics = (env.get("payload") or {}).get("metrics") or {}
                cpu = (metrics.get("cpu") or {}).get("data") or {}
                mem = (metrics.get("memory") or {}).get("data") or {}
                if isinstance(cpu.get("percent"), (int, float)):
                    cpu_values.append(cpu["percent"])
                if isinstance(mem.get("percent"), (int, float)):
                    ram_values.append(mem["percent"])
            payload = representative.setdefault("payload", {})
            metrics = payload.setdefault("metrics", {})
            if cpu_values:
                metrics["cpu"] = {"status": "ok", "reason": None, "collected_at": metrics.get("cpu", {}).get("collected_at"),
                                  "data": {"percent": sum(cpu_values) / len(cpu_values), "count": metrics.get("cpu", {}).get("data", {}).get("count", 1), "compacted": True}}
            if ram_values:
                metrics.setdefault("memory", {})["data"] = dict((metrics.get("memory", {}).get("data") or {}), percent=sum(ram_values) / len(ram_values), compacted=True)
            self._conn.execute(
                "UPDATE pending SET envelope = ?, ts = ? WHERE id = ?",
                (json.dumps(representative), items[-1][1], items[-1][0]),
            )
            ids = [i[0] for i in items[:-1]]
            self._conn.executemany("DELETE FROM pending WHERE id = ?", [(i,) for i in ids])
            removed += len(ids)
        self._conn.commit()
        return removed

    def _prune_oldest(self, count: int) -> None:
        self._conn.execute("DELETE FROM pending WHERE id IN (SELECT id FROM pending ORDER BY id LIMIT ?)", (count,))
        self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass
