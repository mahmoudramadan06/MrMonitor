"""Upgrade, downgrade and re-upgrade the newest migrations on a scratch database (rollback path).
Also proves the P7 migration backfills device_software from existing inventory snapshots."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BEFORE_PHASE9 = "a3b4c5d6e7f8"


def _alembic(db: str, *args: str) -> None:
    env = dict(os.environ, MRM_DB_URL=f"sqlite:///{db}", MRM_DATA_DIR=str(Path(db).parent))
    r = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]


def _tables(db: str) -> set[str]:
    con = sqlite3.connect(db)
    try:
        return {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    finally:
        con.close()


def test_phase9_migrations_roundtrip_and_backfill():
    with tempfile.TemporaryDirectory() as tmp:
        db = str(Path(tmp) / "m.db")
        _alembic(db, "upgrade", BEFORE_PHASE9)
        assert "posture_scores" not in _tables(db)
        con = sqlite3.connect(db)
        con.execute("insert into inventory_snapshots (device_id, content_hash, software, software_count, overflow, "
                    "skipped_update_entries, received_at) values ('d1','h', ?, 2, 0, 0, '2026-01-01 00:00:00')",
                    (json.dumps([{"name": "7-Zip", "version": "23", "publisher": "Igor"}, {"name": "7-zip", "version": "23"},
                                 {"name": "Chrome"}]),))
        con.commit()
        con.close()
        _alembic(db, "upgrade", "head")
        t = _tables(db)
        assert {"posture_scores", "device_software", "saved_searches"} <= t
        con = sqlite3.connect(db)
        names = sorted(r[0] for r in con.execute("select name from device_software where device_id='d1'"))
        con.close()
        assert names == ["7-Zip", "Chrome"]             # duplicate by name+version collapsed
        _alembic(db, "downgrade", BEFORE_PHASE9)
        t = _tables(db)
        assert not ({"posture_scores", "device_software", "saved_searches"} & t)
        assert "inventory_snapshots" in t               # older data untouched by the rollback
        _alembic(db, "upgrade", "head")
        assert "device_software" in _tables(db)
