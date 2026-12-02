"""The Windows service log is size-capped (it used to grow without limit)."""
from __future__ import annotations

import os

from server.rolling_log import RollingStream


def test_rolls_over_at_the_cap_and_keeps_one_old_copy(tmp_path):
    path = str(tmp_path / "svc.out")
    s = RollingStream(path, max_bytes=1000)
    for i in range(200):
        s.write(f"line {i:04d} " + "x" * 40 + "\n")
    s.flush()
    assert os.path.exists(path + ".1")
    assert not os.path.exists(path + ".2")
    assert os.path.getsize(path) < 1200 and os.path.getsize(path + ".1") < 1200
    assert s.isatty() is False
    assert "line 0199" in open(path).read()            # newest text is in the live file


def test_write_never_raises_after_close(tmp_path):
    s = RollingStream(str(tmp_path / "a.out"), max_bytes=10)
    s._fh.close()
    assert s.write("hello") == 5                          # swallowed, service must not die on a log write
    s.flush()
