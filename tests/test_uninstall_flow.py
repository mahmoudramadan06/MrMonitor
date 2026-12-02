"""The uninstall flow: what the helper scripts do, what the agent reports, and what the
server remembers afterwards.

The review that produced these tests found that a console-run agent (no service at all)
and a system-wide systemd install were both left running and installed after an
"uninstall", so the device stayed online while the operator believed it was gone.
"""
import argparse
import os
import stat
import subprocess
import sys

import pytest


# --------------------------------------------------------------------- agent side
def test_posix_uninstall_script_is_valid_sh_and_covers_every_scope(tmp_path):
    from agent.core.uninstall import posix_script

    nasty = str(tmp_path / "a dir with 'quote'")
    script = posix_script(nasty, pid=4321)
    helper = tmp_path / "u.sh"
    helper.write_bytes(script.encode())
    # sh -n parses without running: catches quoting and syntax mistakes
    r = subprocess.run(["sh", "-n", str(helper)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "systemctl --user disable --now servermonitoragent" in script
    assert "systemctl disable --now servermonitoragent" in script          # system scope too
    assert "$HOME/.config/systemd/user/servermonitoragent.service" in script
    assert "/etc/systemd/system/servermonitoragent.service" in script
    assert "kill -TERM 4321" in script and "kill -KILL 4321" in script     # console-run agent
    import shlex
    assert shlex.quote(nasty) in script                                    # quoted, not pasted raw
    assert "rm -rf " in script and "rm -f \"$0\"" in script


def test_windows_uninstall_script_kills_only_this_process():
    from agent.core.uninstall import windows_script

    script = windows_script(r"C:\ProgramData\MrMonitor Agent", pid=4321)
    assert "\r\n" in script
    assert "\n" not in script.replace("\r\n", "")           # cmd.exe wants CRLF only
    assert "sc.exe stop MrMonitorAgent" in script
    assert "sc.exe delete MrMonitorAgent" in script
    assert "taskkill /PID 4321 /F" in script
    assert "/T" not in script                               # /T would kill this helper too
    assert 'rmdir /s /q "%MRM_DATA_DIR%"' in script
    assert 'del "%~f0"' in script
    assert "ping 127.0.0.1 -n 6" in script                  # 5 s for the result to reach the server


@pytest.mark.skipif(os.name == "nt", reason="POSIX helper paths; Windows has its own test below")
def test_executor_uninstall_writes_helper_and_reports_what_it_removed(tmp_path, monkeypatch):
    from agent.adapters.linux import LinuxAdapter
    from agent.commands.executor import CommandExecutor
    from agent.core import uninstall as uni

    started = {}

    class FakePopen:
        def __init__(self, argv, **kwargs):
            started["argv"] = argv
            started["kwargs"] = kwargs

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    ex = CommandExecutor(LinuxAdapter(), data_dir=str(tmp_path))
    result = ex.execute({"type": "agent.uninstall", "params": {}})

    assert result["status"] == "done"
    payload = result["result"]
    assert payload["uninstall_scheduled_in_s"] == uni.WAIT_S
    assert payload["service_scope"] in {"process-only", "systemd-user", "systemd-system"}
    assert "offline" in payload["note"]
    helper = started["argv"][0]
    assert helper.endswith("mrmonitor_uninstall.sh")
    assert stat.S_IMODE(os.stat(helper).st_mode) == 0o700
    body = open(helper, encoding="utf-8").read()
    assert str(os.getpid()) in body            # stops this process if it is not a service
    os.unlink(helper)


@pytest.mark.skipif(os.name == "nt", reason="POSIX helper paths; Windows has its own test below")
def test_restart_uses_its_own_helper_file(tmp_path, monkeypatch):
    from agent.adapters.linux import LinuxAdapter
    from agent.commands.executor import CommandExecutor

    started = []

    class FakePopen:
        def __init__(self, argv, **kwargs):
            started.append(argv[0])

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    ex = CommandExecutor(LinuxAdapter(), data_dir=str(tmp_path))
    assert ex.execute({"type": "agent.restart", "params": {}})["status"] == "done"
    assert started[0].endswith("mrmonitor_restart.sh")
    body = open(started[0], encoding="utf-8").read()
    assert "systemctl --user restart servermonitoragent" in body
    assert "systemctl restart servermonitoragent" in body   # system scope fallback
    os.unlink(started[0])


@pytest.mark.skipif(os.name == "nt", reason="POSIX helper paths; Windows has its own test below")
def test_cli_uninstall_says_so_when_no_service_is_installed(tmp_path, monkeypatch, capsys):
    from agent import __main__ as entry

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MRM_AGENT_DIR", str(tmp_path / "agentdata"))

    def no_systemctl(argv, **kwargs):
        if argv and argv[0] == "systemctl":
            raise FileNotFoundError(argv[0])
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", no_systemctl)
    code = entry.cmd_uninstall(argparse.Namespace(data_dir=str(tmp_path / "agentdata")))
    out = capsys.readouterr().out
    assert code == 0
    assert "not installed as a service" in out
    assert "data directory kept" in out


# -------------------------------------------------------------------- server side
def _soon():
    from datetime import datetime, timedelta, timezone
    return datetime.now(timezone.utc) + timedelta(minutes=5)


def _device_and_command(status="done", result=None):
    from server.db import Command, Device, SessionLocal
    from tests.test_rbac import TestClient, app

    with TestClient(app):
        pass
    s = SessionLocal()
    if s.get(Device, "un-1") is None:
        s.add(Device(id="un-1", hostname="uninstall-box", type="user", token_hash="r",
                     revoked=False))
        s.commit()
    cmd = Command(id="cmd-un-1", device_id="un-1", type="agent.uninstall", params={},
                  status=status, issued_by="admin", nonce="n", signature="s",
                  expires_at=_soon())
    existing = s.get(Command, "cmd-un-1")
    if existing:
        s.delete(existing)
        s.commit()
    s.add(cmd)
    s.commit()
    return s, cmd


def test_uninstall_result_leaves_a_mark_on_the_device_timeline():
    from server.db import DeviceEvent, Device, SessionLocal
    from server.main import _record_command_outcome

    s, cmd = _device_and_command()
    device = s.get(Device, "un-1")
    cmd.result = {"ok": True, "service_scope": "systemd-user", "uninstall_scheduled_in_s": 5}
    _record_command_outcome(s, device, cmd)
    s.commit()
    events = (s.query(DeviceEvent)
              .filter(DeviceEvent.device_id == "un-1",
                      DeviceEvent.event_type == "agent_uninstalled")
              .all())
    assert events, "an uninstall that reports done must be visible on the device timeline"
    assert events[-1].data["command_id"] == "cmd-un-1"
    assert events[-1].data["service_scope"] == "systemd-user"
    assert events[-1].severity == "warning"
    s.close()


def test_failed_uninstall_does_not_claim_the_agent_is_gone():
    from server.db import DeviceEvent, Device, SessionLocal
    from server.main import _record_command_outcome

    s, cmd = _device_and_command(status="failed")
    device = s.get(Device, "un-1")
    before = s.query(DeviceEvent).filter(DeviceEvent.device_id == "un-1").count()
    _record_command_outcome(s, device, cmd)
    s.commit()
    after = s.query(DeviceEvent).filter(DeviceEvent.device_id == "un-1").count()
    assert after == before
    s.close()


def test_other_command_results_do_not_touch_the_timeline():
    from server.db import Command, Device, DeviceEvent
    from server.main import _record_command_outcome

    s, _ = _device_and_command()
    device = s.get(Device, "un-1")
    other = Command(id="cmd-un-2", device_id="un-1", type="agent.restart", params={},
                    status="done", issued_by="admin", nonce="n2", signature="s2",
                    expires_at=_soon())
    before = s.query(DeviceEvent).filter(DeviceEvent.device_id == "un-1").count()
    _record_command_outcome(s, device, other)
    s.commit()
    assert s.query(DeviceEvent).filter(DeviceEvent.device_id == "un-1").count() == before
    s.close()


@pytest.mark.skipif(os.name != "nt", reason="Windows-only launch path")
def test_windows_executor_uninstall_launches_cmd_helper(tmp_path, monkeypatch):
    from agent.adapters import build_adapter
    from agent.commands.executor import CommandExecutor

    started = {}

    class FakePopen:
        def __init__(self, argv, **kwargs):
            started["argv"] = argv
            started["env"] = kwargs.get("env") or {}

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    ex = CommandExecutor(build_adapter(), data_dir=str(tmp_path))
    result = ex.execute({"type": "agent.uninstall", "params": {}})
    assert result["status"] == "done"
    assert result["result"]["service_scope"] == "windows-service"
    assert started["argv"][0] == "cmd.exe"
    assert started["argv"][2].endswith("mrmonitor_uninstall.cmd")
    assert started["env"]["MRM_DATA_DIR"] == str(tmp_path)
    body = open(started["argv"][2], newline="", encoding="utf-8").read()
    assert "sc.exe delete MrMonitorAgent" in body and "\r\n" in body
    os.unlink(started["argv"][2])
