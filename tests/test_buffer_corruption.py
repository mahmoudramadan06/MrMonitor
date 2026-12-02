"""Abuse the offline buffer file: truncation, garbage, zero bytes, wrong file type, read-only."""
import os
import glob
import pytest
from agent.core.buffer import OfflineBuffer
from tests.test_buffer import env


def _dbfiles(d):
    return [p for p in glob.glob(os.path.join(d, "*")) if os.path.isfile(p)]


@pytest.mark.parametrize("mode", ["truncate", "garbage", "zero", "empty"])
def test_corrupt_buffer_recovers(tmp_path, mode):
    b = OfflineBuffer(str(tmp_path))
    for i in range(50):
        b.add(env(i))
    b.close() if hasattr(b, "close") else None
    main = max(_dbfiles(str(tmp_path)), key=os.path.getsize)
    data = open(main, "rb").read()
    if mode == "truncate":
        open(main, "wb").write(data[: len(data) // 3])
    elif mode == "garbage":
        open(main, "wb").write(os.urandom(len(data)))
    elif mode == "zero":
        open(main, "wb").write(b"\0" * len(data))
    else:
        open(main, "wb").write(b"")
    for p in _dbfiles(str(tmp_path)):
        if p != main and p.endswith(("-wal", "-shm")):
            os.remove(p)
    nb = OfflineBuffer(str(tmp_path))      # must not raise
    nb.add(env(1000))                        # must be usable afterwards
    assert any(e["seq"] == 1000 for _, e in nb.pending())
