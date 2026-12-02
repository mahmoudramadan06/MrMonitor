import os, sqlite3, time
import pytest
from server import backup


def _mkdb(path):
    c = sqlite3.connect(path); c.execute("create table t(x)"); c.executemany("insert into t values (?)", [(i,) for i in range(100)]); c.commit(); c.close()


def test_backup_is_consistent_rotated_and_deadman(tmp_path, monkeypatch):
    src = tmp_path / "live.db"; _mkdb(src)
    monkeypatch.setattr(backup, "_db_path", lambda: src)
    d = tmp_path / "bk"
    assert backup.status(d)["state"] == "none"
    out = backup.run_backup(d)
    conn = sqlite3.connect(out)
    try:
        assert conn.execute("select count(*) from t").fetchone()[0] == 100
    finally:
        conn.close()  # keep the file unlocked so rotation works on Windows
    assert backup.status(d)["state"] == "ok"
    assert backup.run_if_due(d) is None                                   # fresh enough: no new file
    old = time.time() - 40 * 3600; os.utime(out, (old, old))
    assert backup.status(d)["state"] == "stale"                           # dead-man trips
    for i in range(10):
        backup.run_backup(d, keep=3)
    assert len(list(d.glob("monitor-*.db"))) == 3                         # rotation
    assert not list(d.glob("*.part"))


def test_corrupt_source_is_rejected_not_stored(tmp_path):
    bad = tmp_path / "bad.db"; bad.write_bytes(os.urandom(4096))
    with pytest.raises(Exception):
        backup.run_backup(tmp_path / "bk", src=bad)
    assert not list((tmp_path / "bk").glob("monitor-*.db"))


def test_signing_keys_are_backed_up_with_the_database_and_rotated(tmp_path, monkeypatch):
    from server import config
    data = tmp_path / "data"; (data / "keys").mkdir(parents=True)
    (data / "keys" / "server_signing_key.pem").write_text("PRIVATE-TEST")
    (data / "keys" / "server_signing_key.pub.pem").write_text("PUBLIC-TEST")
    monkeypatch.setattr(config, "DATA_DIR", data)
    src = tmp_path / "live.db"; _mkdb(src)
    monkeypatch.setattr(backup, "_db_path", lambda: src)
    d = tmp_path / "bk"
    first = backup.run_backup(d, keep=2)
    kd = first.with_suffix(".keys")
    assert (kd / "server_signing_key.pem").read_text() == "PRIVATE-TEST"
    if os.name != "nt":
        assert oct((kd / "server_signing_key.pem").stat().st_mode & 0o777) == "0o600"
    for _ in range(3):
        backup.run_backup(d, keep=2)
    assert not kd.exists()                                  # rotated away with its database copy
    assert len(list(d.glob("monitor-*.keys"))) == 2
