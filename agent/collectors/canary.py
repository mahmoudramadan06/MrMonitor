"""Ransomware tripwire (proposal P9). ALERT ONLY: it reports, it never blocks, kills or isolates.

Two signals in the folders the owner lists in agent.json `canary_dirs` (empty = OFF):
  1. a hidden canary file per folder that nothing legitimate touches; if it is changed, renamed or
     deleted, `canary_tripped` is reported and the canary is re-armed;
  2. the number of files created, changed or deleted between two polls in those folders; at or above
     `canary_rate` (default 100 in one 30 s poll) `mass_file_change` is reported.
Honest limits: polling, not a filesystem watch, so a fast attack is seen at the next poll; a folder
with more than MAX_FILES files is only sampled up to that cap."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

MAX_FILES = 20000
CANARY_PREFIX = ".mrm-canary-"


_UNREADABLE = "unreadable"       # exists but cannot be read right now (antivirus lock, permissions)


def _sha(path: Path) -> str | None:
    """sha256, None only when the file is really gone, _UNREADABLE for a transient read error."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None
    except OSError:
        return _UNREADABLE


def _hide(path: Path) -> None:
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02)   # FILE_ATTRIBUTE_HIDDEN
        except Exception:  # noqa: BLE001 - hidden is a nicety, the dot name stays
            pass


class CanaryWatch:
    def __init__(self, dirs: list[str], state_file: str, rate: int = 100) -> None:
        self.dirs = [d for d in dirs if d]
        self.rate = max(10, int(rate))
        self.state_file = Path(state_file)
        self._canaries: dict[str, dict[str, str]] = {}      # dir -> {"path","sha"}
        self._snap: dict[str, tuple[int, int]] | None = None
        self.meta = "disabled (no canary_dirs configured)" if not self.dirs else "pending"
        if self.dirs:
            self._load()

    def _load(self) -> None:
        try:
            saved = json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            saved = {}
        for d in self.dirs:
            c = saved.get(d)
            if not (c and Path(c.get("path", "")).exists()):
                if c:                                # the saved canary is gone: that is a trip, report it
                    self._canaries[d] = c
                    continue
                self._arm(d)
            else:
                self._canaries[d] = c
        self._save()

    def _save(self) -> None:
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps(self._canaries))
        except OSError:
            pass

    def _arm(self, d: str) -> None:
        path = Path(d) / f"{CANARY_PREFIX}{secrets.token_hex(4)}.dat"
        try:
            path.write_bytes(secrets.token_bytes(512))
            _hide(path)
            sha = _sha(path)
            if sha in (None, _UNREADABLE):          # cannot fingerprint it: do not arm a canary that would false-trip
                self._canaries.pop(d, None)
                return
            self._canaries[d] = {"path": str(path), "sha": sha}
        except OSError:
            self._canaries.pop(d, None)

    def _scan(self) -> dict[str, tuple[int, int]]:
        snap: dict[str, tuple[int, int]] = {}
        for d in self.dirs:
            for dirpath, _dn, files in os.walk(d):
                for name in files:
                    if len(snap) >= MAX_FILES:
                        return snap
                    if name.startswith(CANARY_PREFIX):
                        continue
                    p = os.path.join(dirpath, name)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    snap[p] = (st.st_size, int(st.st_mtime))
        return snap

    def poll(self) -> list[dict[str, Any]]:
        if not self.dirs:
            return []
        events: list[dict[str, Any]] = []
        for d in self.dirs:
            c = self._canaries.get(d)
            if c is None:
                if os.path.isdir(d):
                    self._arm(d)
                    self._save()
                continue
            p = Path(c["path"])
            sha = _sha(p)
            if sha == _UNREADABLE:
                continue                              # a locked file is not tampering; look again next poll
            if sha is None or sha != c["sha"]:
                events.append({"event_type": "canary_tripped", "severity": "critical",
                               "data": {"folder": d, "canary": c["path"],
                                        "reason": "missing_or_renamed" if sha is None else "modified"}})
                self._canaries.pop(d, None)
                if os.path.isdir(d):
                    self._arm(d)                      # re-arm so the next tamper is a new trip
                self._save()
        try:
            snap = self._scan()
        except Exception as exc:  # noqa: BLE001
            self.meta = f"error: {exc}"
            return events
        if self._snap is not None:
            changed = sum(1 for k, v in snap.items() if self._snap.get(k) != v)
            changed += sum(1 for k in self._snap if k not in snap)
            if changed >= self.rate:
                events.append({"event_type": "mass_file_change", "severity": "critical",
                               "data": {"changed": changed, "threshold": self.rate, "folders": self.dirs[:5]}})
        self._snap = snap
        self.meta = f"ok ({len(self._canaries)} canaries, {len(snap)} files watched)"
        return events
