"""Event-tier collector: USB attach/detach and audited-file changes.

Polling-based and honest about it: USB diffs come from adapter snapshots, file
auditing is a periodic snapshot diff of configured paths (not a filesystem
watch), caps are applied and overflow is reported as its own event instead of
silently dropping changes.
"""
from __future__ import annotations

import os
from typing import Any

MAX_FILE_EVENTS_PER_POLL = 50
MAX_FILES_SCANNED = 20000
USB_COPY_MIN_STEP = 1024 * 1024        # growth below 1 MiB between two polls is not reported


class EventCollector:
    def __init__(self, adapter, audit_paths: list[str] | None = None, canary: Any = None) -> None:
        self.adapter = adapter
        self.canary = canary
        self.audit_paths = list(audit_paths or [])
        self._usb_snapshot: dict[str, str] | None = None
        self._file_snapshot: dict[str, tuple[int, int]] | None = None
        self._vol_used: dict[str, int] = {}         # mount -> used bytes at the previous poll
        self._vol_added: dict[str, int] = {}        # mount -> bytes added since the volume was first seen
        self._vol_seen = False
        self._sec_since: str | None = None   # only events after agent start: no history replay
        self.meta: dict[str, Any] = {"usb": "pending", "files": "disabled" if not self.audit_paths else "pending"}

    # ------------------------------------------------------------------ USB
    def _poll_usb(self) -> list[dict[str, Any]]:
        result = self.adapter.usb_devices()
        if result.status != "ok":
            self.meta["usb"] = f"{result.status}: {result.reason}"
            return []
        current = {d["device"]: d.get("label", d["device"]) for d in (result.data or {}).get("devices", [])}
        self.meta["usb"] = f"ok ({len(current)} attached)"
        if self._usb_snapshot is None:
            self._usb_snapshot = current
            return []  # first snapshot establishes the baseline; nothing "happened"
        events: list[dict[str, Any]] = []
        for dev, label in sorted(current.items()):
            if dev not in self._usb_snapshot:
                events.append({"event_type": "usb_inserted", "severity": "warning",
                               "data": {"device": dev, "label": label}})
        for dev, label in sorted(self._usb_snapshot.items()):
            if dev not in current:
                events.append({"event_type": "usb_removed", "severity": "warning",
                               "data": {"device": dev, "label": label}})
        self._usb_snapshot = current
        return events

    # ------------------------------------------------------------------ USB copy volume
    def _poll_usb_copy(self) -> list[dict[str, Any]]:
        """Net growth of a removable volume's used space (spec 8: large copy to USB). Reads sizes
        only, never file names. Honest limit: it is growth of the volume, so it counts anything
        written there (not only files copied from this PC) and deletions offset it."""
        fn = getattr(self.adapter, "removable_volumes", None)
        if fn is None:
            return []
        result = fn()
        if result.status != "ok":
            self.meta["usb_copy"] = f"{result.status}: {result.reason}"
            return []
        vols = {v["mount"]: v for v in (result.data or {}).get("volumes", [])}
        events: list[dict[str, Any]] = []
        for mount, v in vols.items():
            prev = self._vol_used.get(mount)
            if prev is not None and v["used"] - prev >= USB_COPY_MIN_STEP:
                added = v["used"] - prev
                self._vol_added[mount] = self._vol_added.get(mount, 0) + added
                events.append({"event_type": "usb_copy_summary", "severity": "info",
                               "data": {"volume": v.get("label") or mount, "mount": mount,
                                        "bytes_added": added, "total_added": self._vol_added[mount],
                                        "basis": "net growth of used space; sizes only, no file names"}})
            elif prev is None:
                self._vol_added[mount] = 0           # a newly seen volume starts its own count
            self._vol_used[mount] = v["used"]
        for gone in [m for m in self._vol_used if m not in vols]:
            self._vol_used.pop(gone, None)           # unplugged: forget it, the next insert starts at zero
            self._vol_added.pop(gone, None)
        self.meta["usb_copy"] = f"ok ({len(vols)} removable volume(s))"
        return events

    # ------------------------------------------------------------------ security log
    def _poll_security(self) -> list[dict[str, Any]]:
        fn = getattr(self.adapter, "security_events", None)
        if fn is None:
            self.meta["security_log"] = "unsupported: not a Windows adapter"
            return []
        from datetime import datetime, timezone
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        if self._sec_since is None:
            self._sec_since = now_iso
            self.meta["security_log"] = "pending baseline"
            return []
        res = fn(self._sec_since)
        if res.status != "ok":
            self.meta["security_log"] = f"{res.status}: {res.reason}"
            return []  # do not advance the cursor: retry the same window next poll
        data = res.data or {}
        self._sec_since = now_iso
        self.meta["security_log"] = f"ok ({len(data.get('events', []))} events, dropped {data.get('dropped', {})})"
        return list(data.get("events", []))

    # ------------------------------------------------------------------ file audit
    def _scan_files(self) -> dict[str, tuple[int, int]]:
        snapshot: dict[str, tuple[int, int]] = {}
        scanned = 0
        for root_path in self.audit_paths:
            for dirpath, _dirnames, filenames in os.walk(root_path):
                for name in filenames:
                    if scanned >= MAX_FILES_SCANNED:
                        return snapshot
                    path = os.path.join(dirpath, name)
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    snapshot[path] = (st.st_size, int(st.st_mtime))
                    scanned += 1
        return snapshot

    def _poll_files(self) -> list[dict[str, Any]]:
        if not self.audit_paths:
            self.meta["files"] = "disabled (no audit paths configured)"
            return []
        try:
            current = self._scan_files()
        except Exception as exc:  # noqa: BLE001
            self.meta["files"] = f"error: {exc}"
            return []
        self.meta["files"] = f"ok ({len(current)} files in {len(self.audit_paths)} paths)"
        if self._file_snapshot is None:
            self._file_snapshot = current
            return []
        events: list[dict[str, Any]] = []
        for path in sorted(current):
            if path not in self._file_snapshot:
                events.append({"event_type": "file_created", "severity": "info", "data": {"path": path}})
            elif current[path] != self._file_snapshot[path]:
                events.append({"event_type": "file_modified", "severity": "info", "data": {"path": path}})
        for path in sorted(self._file_snapshot):
            if path not in current:
                events.append({"event_type": "file_deleted", "severity": "warning", "data": {"path": path}})
        self._file_snapshot = current
        if len(events) > MAX_FILE_EVENTS_PER_POLL:
            overflow = len(events) - MAX_FILE_EVENTS_PER_POLL
            events = events[:MAX_FILE_EVENTS_PER_POLL]
            events.append({"event_type": "file_audit_overflow", "severity": "warning",
                           "data": {"dropped": overflow,
                                    "note": "more changes than the per-poll cap; these paths changed but are not listed"}})
        return events

    # ------------------------------------------------------------------ poll
    def poll(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        try:
            events.extend(self._poll_usb())
        except Exception as exc:  # noqa: BLE001
            self.meta["usb"] = f"error: {exc}"
        try:
            events.extend(self._poll_usb_copy())
        except Exception as exc:  # noqa: BLE001
            self.meta["usb_copy"] = f"error: {exc}"
        try:
            events.extend(self._poll_security())
        except Exception as exc:  # noqa: BLE001
            self.meta["security_log"] = f"error: {exc}"
        if self.canary is not None:
            try:
                events.extend(self.canary.poll())
                self.meta["canary"] = self.canary.meta
            except Exception as exc:  # noqa: BLE001
                self.meta["canary"] = f"error: {exc}"
        try:
            events.extend(self._poll_files())
        except Exception as exc:  # noqa: BLE001
            self.meta["files"] = f"error: {exc}"
        return events
