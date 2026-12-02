"""Install the monitor server itself as a service: Windows SCM or systemd.

The server must come back by itself after a power cut or reboot, with no human
step. Windows: a pywin32 service that runs uvicorn in-process, start type AUTO
(delayed where configured), SCM failure actions restart it. Linux: a systemd
unit with Restart=always, enabled at boot.

Usage (on the server host):
    python -m server.service install [--port 8080] [--host 0.0.0.0]
    python -m server.service status | start | stop | uninstall
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SERVICE_NAME = "MrMonitorServer"
DISPLAY_NAME = "MrMonitor Server"

WINDOWS_ENTRY = '''import os
import sys

sys.path.insert(0, {root!r})

# A service process has no console: sys.stdout/stderr are None, and uvicorn's log
# formatter calls sys.stdout.isatty() while building its config, which kills the
# service before it serves a single request. Give it a real file to write to.
if sys.stdout is None or sys.stderr is None:
    import tempfile
    _log = os.path.join(tempfile.gettempdir(), "mrmonitor-server-service.out")
    try:
        from server.rolling_log import RollingStream
        _stream = RollingStream(_log)
    except OSError:
        _stream = open(os.devnull, "w")
    if sys.stdout is None:
        sys.stdout = _stream
    if sys.stderr is None:
        sys.stderr = _stream

import servicemanager
import win32event
import win32service
import win32serviceutil


class MrMonitorServerService(win32serviceutil.ServiceFramework):
    _svc_name_ = "{name}"
    _svc_display_name_ = "{display}"
    _svc_description_ = "MrMonitor monitoring server (dashboard + ingest + alerts)."

    def __init__(self, args):
        super().__init__(args)
        self.stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self._server = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_handle)
        if self._server is not None:
            self._server.should_exit = True

    def SvcDoRun(self):
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
        try:
            import asyncio

            import uvicorn
            from server.main import app
            from server.tls import ssl_kwargs
            config = uvicorn.Config(app, host={host!r}, port={port}, log_level="info",
                                    **ssl_kwargs())
            self._server = uvicorn.Server(config)
            # The SCM calls SvcDoRun from a non-main thread; the default Proactor loop
            # installs a signal wakeup fd and fails there. The server never uses asyncio
            # subprocesses (ping/backup run synchronously), so the selector loop is safe.
            from server.service import serve_without_signals
            loop = asyncio.SelectorEventLoop()
            try:
                asyncio.set_event_loop(loop)
                loop.run_until_complete(serve_without_signals(self._server))
            finally:
                loop.close()
        except Exception:
            import traceback
            msg = "MrMonitor server crashed: " + traceback.format_exc()
            try:
                import tempfile
                with open(os.path.join(tempfile.gettempdir(), "mrmonitor-server-service.log"), "a") as fh:
                    fh.write(msg + chr(10))
            except OSError:
                pass
            servicemanager.LogErrorMsg(msg)
            raise


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(MrMonitorServerService)
'''

SYSTEMD_UNIT = """[Unit]
Description={display} (MrMonitor monitoring server)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={python} -m uvicorn server.main:app --host {host} --port {port}{tls_flags}
WorkingDirectory={root}
Restart=always
RestartSec=3
# Give SQLite time to close cleanly on stop
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
"""



async def serve_without_signals(server) -> None:
    """Run a uvicorn Server without installing signal handlers.

    The Windows SCM calls SvcDoRun from a non-main thread, where signal.signal()
    raises ValueError. uvicorn's Server.serve() wraps startup/main_loop/shutdown in
    capture_signals(), so drive the three phases directly instead.
    """
    # Mirror uvicorn's Server._serve minus capture_signals().
    config = server.config
    if not config.loaded:
        config.load()
    server.lifespan = config.lifespan_class(config)
    await server.startup()
    if not server.should_exit:
        try:
            await server.main_loop()
        finally:
            await server.shutdown()


def _root() -> Path:
    return Path(__file__).resolve().parent.parent


def write_windows_entry(host: str, port: int) -> Path:
    entry = _root() / "server_service_entry.py"
    entry.write_text(WINDOWS_ENTRY.format(root=str(_root()), name=SERVICE_NAME,
                                          display=DISPLAY_NAME, host=host, port=port),
                     encoding="utf-8")
    return entry


def _set_service_pythonpath(service_name: str, root: str) -> None:
    """pythonservice.exe runs with cwd=System32, so it cannot import the entry module
    by name unless the repo root is on the service's PYTHONPATH. The SCM passes the
    service's registry Environment block to the process, so set it there."""
    try:
        import winreg
    except ImportError:  # not on Windows (or a simulated nt install in tests)
        return
    key_path = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "Environment", 0, winreg.REG_MULTI_SZ, [f"PYTHONPATH={root}"])
    except OSError as exc:
        print(f"warning: could not set the service PYTHONPATH: {exc}", file=sys.stderr)


def install(host: str = "0.0.0.0", port: int = 8080) -> int:
    if os.name == "nt":
        entry = write_windows_entry(host, port)
        r = subprocess.run([sys.executable, str(entry), "--startup", "auto", "install"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(f"error: {r.stderr or r.stdout}", file=sys.stderr)
            return 1
        _set_service_pythonpath(SERVICE_NAME, str(_root()))
        # delayed auto-start: the server starts after the network stack is up
        subprocess.run(["sc.exe", "config", SERVICE_NAME, "start=", "delayed-auto"],
                       capture_output=True, text=True)
        subprocess.run(["sc.exe", "failure", SERVICE_NAME, "reset=", "86400",
                        "actions=", "restart/5000/restart/30000/restart/60000"],
                       capture_output=True, text=True)
        r = subprocess.run([sys.executable, str(entry), "start"], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"error: start failed: {r.stderr or r.stdout}", file=sys.stderr)
            return 1
        print(f"{DISPLAY_NAME} installed (auto, delayed) and started on {host}:{port}")
        return 0
    return _install_systemd(host, port)


def _install_systemd(host: str, port: int) -> int:
    from .tls import ssl_kwargs

    tls = ssl_kwargs()
    tls_flags = ""
    if tls:
        tls_flags = f" --ssl-certfile {tls['ssl_certfile']} --ssl-keyfile {tls['ssl_keyfile']}"
    unit = SYSTEMD_UNIT.format(display=DISPLAY_NAME, python=sys.executable,
                               host=host, port=port, root=str(_root()), tls_flags=tls_flags)
    if os.geteuid() == 0:
        path = Path("/etc/systemd/system/mrmonitor-server.service")
        path.write_text(unit, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True)
        r = subprocess.run(["systemctl", "enable", "--now", "mrmonitor-server"],
                           capture_output=True, text=True)
        print(r.stdout or r.stderr or f"enabled {path}")
        return 0 if r.returncode == 0 else 1
    # Non-root: user unit + linger so it starts at boot without a login session.
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    path = unit_dir / "mrmonitor-server.service"
    path.write_text(unit.replace("WantedBy=multi-user.target", "WantedBy=default.target"),
                    encoding="utf-8")
    subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True)
    r = subprocess.run(["systemctl", "--user", "enable", "--now", "mrmonitor-server"],
                       capture_output=True, text=True)
    linger = subprocess.run(["loginctl", "enable-linger", os.environ.get("USER", "")],
                            capture_output=True, text=True)
    print(r.stdout or r.stderr or f"enabled {path}")
    if linger.returncode != 0:
        print("warning: could not enable linger; the user unit starts only after login. "
              "Run as root for a system-wide service.", file=sys.stderr)
    return 0 if r.returncode == 0 else 1


def status() -> int:
    if os.name == "nt":
        r = subprocess.run(["sc.exe", "query", SERVICE_NAME], capture_output=True, text=True)
        print(r.stdout or r.stderr)
        return 0 if r.returncode == 0 else 1
    r = subprocess.run(["systemctl", "status", "mrmonitor-server", "--no-pager"],
                       capture_output=True, text=True)
    print(r.stdout or r.stderr)
    return 0 if r.returncode == 0 else 1


def uninstall() -> int:
    if os.name == "nt":
        r = subprocess.run(["sc.exe", "stop", SERVICE_NAME], capture_output=True, text=True)
        r = subprocess.run(["sc.exe", "delete", SERVICE_NAME], capture_output=True, text=True)
        print(r.stdout or r.stderr)
        return 0 if r.returncode == 0 else 1
    subprocess.run(["systemctl", "--user", "disable", "--now", "mrmonitor-server"],
                   capture_output=True, text=True)
    subprocess.run(["systemctl", "disable", "--now", "mrmonitor-server"], capture_output=True, text=True)
    for path in (Path.home() / ".config" / "systemd" / "user" / "mrmonitor-server.service",
                 Path("/etc/systemd/system/mrmonitor-server.service")):
        if path.exists():
            path.unlink()
    print("uninstalled")
    return 0


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="server.service", description="MrMonitor server service")
    parser.add_argument("command", choices=["install", "status", "uninstall"])
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    if args.command == "install":
        return install(args.host, args.port)
    if args.command == "status":
        return status()
    return uninstall()


if __name__ == "__main__":
    raise SystemExit(main())
