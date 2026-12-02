"""Boot survival: service units auto-start and restart, reboot works on both platforms."""
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from agent.adapters.base import ok


def test_server_systemd_unit_autostarts_and_restarts(tmp_path):
    from server import service as svc

    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    with patch.object(svc, "_root", return_value=tmp_path), \
         patch.object(svc.os, "geteuid", return_value=1000, create=True), \
         patch.object(Path, "home", return_value=tmp_path), \
         patch.object(svc.subprocess, "run", side_effect=fake_run):
        rc = svc._install_systemd("0.0.0.0", 8080)
    assert rc == 0
    unit = (tmp_path / ".config" / "systemd" / "user" / "mrmonitor-server.service").read_text()
    assert "Restart=always" in unit and "RestartSec=3" in unit
    assert "WantedBy=default.target" in unit                 # user unit form
    assert "-m uvicorn server.main:app" in unit and "--port 8080" in unit
    flat = [" ".join(c) for c in calls]
    assert any("enable --now mrmonitor-server" in c for c in flat)   # no manual enable step
    assert any("enable-linger" in c for c in flat)                    # survives logout/boot


def test_server_service_windows_entry_installs_auto_delayed(tmp_path):
    from server import service as svc

    calls = []

    def fake_run(args, **kwargs):
        calls.append([str(a) for a in args])
        return subprocess.CompletedProcess(args, 0, "", "")

    registered = []
    with patch.object(svc, "_root", return_value=tmp_path), \
         patch.object(svc.os, "name", "nt"), \
         patch.object(svc.subprocess, "run", side_effect=fake_run), \
         patch.object(svc, "_set_service_pythonpath", side_effect=lambda n, r: registered.append((n, r))), \
         patch.object(svc.sys, "executable", "python.exe"):
        rc = svc.install("0.0.0.0", 8080)
    assert rc == 0
    # pythonservice.exe starts in System32: the repo root must reach it via the service env
    assert registered == [("MrMonitorServer", str(tmp_path))]
    entry = (tmp_path / "server_service_entry.py").read_text()
    assert "ServiceFramework" in entry and "uvicorn.Server" in entry and "should_exit" in entry
    assert "SelectorEventLoop" in entry  # SCM runs SvcDoRun off the main thread: Proactor dies there
    # A service has no console: sys.stdout is None, and uvicorn's formatter calls isatty()
    assert "sys.stdout is None" in entry
    flat = [" ".join(c) for c in calls]
    assert any("--startup auto install" in c for c in flat)
    assert any("config MrMonitorServer start= delayed-auto" in c for c in flat)   # boot start
    assert any("failure MrMonitorServer" in c and "restart/5000" in c for c in flat)  # auto-restart


def test_agent_systemd_install_enables_immediately(tmp_path):
    from agent import __main__ as agent_main

    calls = []

    def fake_run(args, **kwargs):
        calls.append([str(a) for a in args])
        return subprocess.CompletedProcess(args, 0, "", "")

    class Cfg:
        data_dir = str(tmp_path)

    with patch.object(agent_main.os, "geteuid", return_value=0, create=True), \
         patch.object(agent_main.subprocess, "run", side_effect=fake_run), \
         patch.object(Path, "write_text", autospec=True, side_effect=lambda self, s, **k: None):
        rc = agent_main._install_systemd(Cfg())
    assert rc == 0
    flat = [" ".join(c) for c in calls]
    assert any("enable --now servermonitoragent" in c for c in flat)
    # root install writes a system-wide unit (starts at boot, no login needed)
    assert any("/etc/systemd/system/servermonitoragent.service" in c or "daemon-reload" in c for c in flat)


def test_linux_reboot_command():
    from agent.adapters.linux import LinuxAdapter
    a = LinuxAdapter()
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    with patch.object(subprocess, "run", side_effect=fake_run):
        r = a.reboot(delay_s=60)
    assert r["ok"] is True
    assert calls and calls[0][:2] == ["shutdown", "-r"] and calls[0][2] == "+1"


def test_windows_reboot_uses_initiate_system_shutdown(monkeypatch):
    """The Windows adapter must call InitiateSystemShutdown with the countdown and no force-reboot flag."""
    import agent.adapters.windows as win
    recorded = {}

    class FakeWin32api:
        @staticmethod
        def InitiateSystemShutdown(machine, message, timeout, force, reboot):
            recorded.update(machine=machine, timeout=timeout, force=force, reboot=reboot)

    import sys
    fake_mod = type(sys)("win32api")
    fake_mod.InitiateSystemShutdown = FakeWin32api.InitiateSystemShutdown
    monkeypatch.setitem(sys.modules, "win32api", fake_mod)
    a = win.WindowsAdapter()
    r = a.reboot(delay_s=60)
    assert r["ok"] is True and recorded["timeout"] == 60 and recorded["reboot"] is True
    assert recorded["force"] is False        # a logged-on user is not thrown out without warning


def test_generated_service_entries_compile():
    """Both Windows entry templates must be valid Python after .format().

    A stray escape inside the template (a "\n" that becomes a real newline in the
    generated file) once produced an unterminated string literal that only CI saw.
    """
    from agent.winservice import ENTRY_TEMPLATE
    from server.service import WINDOWS_ENTRY

    server_src = WINDOWS_ENTRY.format(root="/repo", name="MrMonitorServer",
                                      display="MrMonitor Server", host="0.0.0.0", port=8097)
    compile(server_src, "server_service_entry.py", "exec")
    agent_src = ENTRY_TEMPLATE.format(root="/repo", data_dir="/data")
    compile(agent_src, "_service_entry.py", "exec")
    assert "sys.stdout is None" in server_src and "sys.stdout is None" in agent_src


def test_serve_without_signals_runs_off_the_main_thread():
    """The SCM calls SvcDoRun from a non-main thread; uvicorn's serve() installs
    signal handlers there and dies with ValueError. serve_without_signals must
    actually serve in a non-main thread. Regression: Windows CI failure (signal
    only works in main thread) after the console-less stdout fix."""
    import asyncio
    import socket
    import threading
    import time
    import urllib.request

    import uvicorn

    from server.service import serve_without_signals

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    def run():
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        loop = asyncio.SelectorEventLoop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(serve_without_signals(server))
        finally:
            loop.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    ok = False
    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
            ok = True
            break
        except Exception:
            time.sleep(0.5)
    assert ok, "serve_without_signals never served in a non-main thread"
