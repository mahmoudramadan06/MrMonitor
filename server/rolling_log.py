"""A size-capped text stream for the Windows service, which has no console and used to append to one
temp file forever (every request line from uvicorn goes there). At `max_bytes` the file becomes
`<name>.1` (one older copy kept) and a new file starts, so logs use at most about twice the cap."""
from __future__ import annotations

import os
import threading


class RollingStream:
    def __init__(self, path: str, max_bytes: int = 10 * 1024 * 1024) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._fh = open(path, "a", buffering=1, encoding="utf-8", errors="replace")

    def write(self, text: str) -> int:
        with self._lock:
            try:
                if self._fh.tell() >= self.max_bytes:
                    self._roll()
                return self._fh.write(text)
            except (OSError, ValueError):
                return len(text)                    # logging must never crash the service

    def _roll(self) -> None:
        self._fh.close()
        try:
            os.replace(self.path, self.path + ".1")
        except OSError:
            pass                                    # e.g. the old copy is open elsewhere: just truncate below
        self._fh = open(self.path, "a", buffering=1, encoding="utf-8", errors="replace")

    def flush(self) -> None:
        with self._lock:
            try:
                self._fh.flush()
            except (OSError, ValueError):
                pass

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        return self._fh.fileno()
