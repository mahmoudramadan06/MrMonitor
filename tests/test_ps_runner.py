"""Embedded PowerShell runner: hash verification, schema validation, timeout kill, single-flight."""
import hashlib
import json
import subprocess

import pytest

from agent.commands import ps_runner


@pytest.fixture
def as_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(ps_runner, "_is_windows", lambda: True)
    monkeypatch.setattr(ps_runner, "scripts_dir", lambda d: tmp_path)  # skip icacls
    return tmp_path


class _FakeProc:
    def __init__(self, output="", pid=4242, hang=False):
        self._output = output
        self.pid = pid
        self._hang = hang

    def communicate(self, timeout=None):
        if self._hang:
            raise subprocess.TimeoutExpired(cmd="powershell", timeout=timeout)
        return self._output, ""


def test_refuses_unknown_and_non_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(ps_runner, "_is_windows", lambda: False)
    assert "unknown_script" in ps_runner.run_script("nope", str(tmp_path))["reason"]
    assert ps_runner.run_script("defender_scan", str(tmp_path))["reason"] == "unsupported_on_this_platform"


def test_runs_validated_json(as_windows, monkeypatch):
    monkeypatch.setattr(ps_runner.subprocess, "Popen",
                        lambda *a, **k: _FakeProc(json.dumps({"ok": True, "scan_type": "quick", "state": "started"})))
    out = ps_runner.run_script("defender_scan", str(as_windows), env={"MRM_SCAN_TYPE": "quick"})
    assert out["ok"] is True and out["state"] == "started"


def test_bad_output_and_schema_violation_are_honest_errors(as_windows, monkeypatch):
    monkeypatch.setattr(ps_runner.subprocess, "Popen", lambda *a, **k: _FakeProc("not json at all"))
    assert "bad_script_output" in ps_runner.run_script("defender_scan", str(as_windows))["reason"]
    monkeypatch.setattr(ps_runner.subprocess, "Popen",
                        lambda *a, **k: _FakeProc(json.dumps({"scan_type": "quick"})))  # missing "ok"
    assert "schema" in ps_runner.run_script("defender_scan", str(as_windows))["reason"]


def test_timeout_kills_process_tree(as_windows, monkeypatch):
    killed = []
    monkeypatch.setattr(ps_runner.subprocess, "Popen", lambda *a, **k: _FakeProc(hang=True))
    monkeypatch.setattr(ps_runner.subprocess, "run",
                        lambda args, **k: killed.append(args) or None)
    out = ps_runner.run_script("defender_scan", str(as_windows), timeout_s=1)
    assert "timeout" in out["reason"]
    assert any("taskkill" in str(a) and "4242" in [str(x) for x in a] for a in killed)


def test_single_flight_lock(as_windows, monkeypatch):
    monkeypatch.setattr(ps_runner.subprocess, "Popen", lambda *a, **k: _FakeProc(json.dumps({"ok": True})))
    ps_runner._LOCK.acquire()
    try:
        assert "busy" in ps_runner.run_script("defender_scan", str(as_windows))["reason"]
    finally:
        ps_runner._LOCK.release()


def test_script_materialization_hash_verified(as_windows):
    path = ps_runner._materialize("defender_scan", str(as_windows))
    expected = hashlib.sha256(ps_runner.SCRIPTS["defender_scan"]["text"].encode()).hexdigest()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected
    # a tampered on-disk file is rewritten from the embedded source, never executed
    path.write_text("Invoke-Evil", encoding="utf-8")
    path2 = ps_runner._materialize("defender_scan", str(as_windows))
    assert hashlib.sha256(path2.read_bytes()).hexdigest() == expected
