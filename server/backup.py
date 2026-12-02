"""SQLite online backups with verification, rotation and a dead-man check (spec §3: backups).

Uses the sqlite3 backup API (consistent while the server writes), verifies each copy with
integrity_check, keeps the newest KEEP files, and reports staleness honestly."""
from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import time
from pathlib import Path

from . import config

log = logging.getLogger("mrm.backup")
KEEP = 7
EVERY_S = 24 * 3600
STALE_AFTER_S = 36 * 3600
BACKUP_DIR = config.DATA_DIR / "backups"


def _db_path() -> Path | None:
    url = config.DB_URL
    if not url.startswith("sqlite:///"):
        return None
    return Path(url[len("sqlite:///"):])


def newest(backup_dir: Path = BACKUP_DIR) -> Path | None:
    files = sorted(backup_dir.glob("monitor-*.db"))
    return files[-1] if files else None


def status(backup_dir: Path = BACKUP_DIR, now: float | None = None) -> dict:
    """Dead-man view: ok / stale / none / unsupported."""
    if _db_path() is None:
        return {"state": "unsupported", "reason": "non-SQLite database: use the database's own backup tooling"}
    now = time.time() if now is None else now
    last = newest(backup_dir)
    if last is None:
        return {"state": "none", "reason": "no backup has been made yet"}
    age = now - last.stat().st_mtime
    return {"state": "stale" if age > STALE_AFTER_S else "ok", "file": last.name, "age_hours": round(age / 3600, 1)}


def _backup_keys(dest: Path) -> None:
    """Copy the command-signing keys next to the database copy. Without the private key a restored
    server cannot sign commands and every enrolled agent would have to be enrolled again. Never fatal:
    a database backup that cannot also copy keys is still worth keeping (the failure is logged)."""
    keys = config.DATA_DIR / "keys"
    try:
        if keys.is_dir():
            out = dest.with_suffix(".keys")
            out.mkdir(mode=0o700, exist_ok=True)
            for f in keys.iterdir():
                if f.is_file():
                    target = out / f.name
                    shutil.copy2(f, target)
                    os.chmod(target, 0o600)
    except OSError:
        log.exception("could not back up the signing keys next to %s", dest.name)


def run_backup(backup_dir: Path = BACKUP_DIR, src: Path | None = None, keep: int = KEEP) -> Path:
    src = src or _db_path()
    if src is None:
        raise RuntimeError("backups are only implemented for SQLite")
    backup_dir.mkdir(parents=True, exist_ok=True)
    dest = backup_dir / f"monitor-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 1_000_000_000:09d}.db"
    tmp = dest.with_suffix(".part")
    s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    d = sqlite3.connect(tmp)
    try:
        s.backup(d)
    finally:
        d.close(); s.close()
    chk = sqlite3.connect(tmp)
    try:
        verdict = chk.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        chk.close()
    if verdict != "ok":
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"backup failed integrity check: {verdict}")
    tmp.replace(dest)
    _backup_keys(dest)
    for old in sorted(backup_dir.glob("monitor-*.db"))[:-keep]:
        old.unlink(missing_ok=True)
        shutil.rmtree(old.with_suffix(".keys"), ignore_errors=True)
    log.info("backup written: %s", dest.name)
    return dest


def run_if_due(backup_dir: Path = BACKUP_DIR, now: float | None = None) -> Path | None:
    if _db_path() is None:
        return None
    now = time.time() if now is None else now
    last = newest(backup_dir)
    if last is not None and now - last.stat().st_mtime < EVERY_S:
        return None
    return run_backup(backup_dir)
