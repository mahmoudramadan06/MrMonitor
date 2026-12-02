"""Agent CLI: `python -m agent enroll|run|status|install|uninstall`."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import subprocess
import platform
import sys
from pathlib import Path

from . import __version__
from .adapters import build_adapter
from .commands.executor import CommandExecutor
from .config import AgentConfig, default_data_dir, hardware_fingerprint
from .core.buffer import OfflineBuffer
from .core.client import AgentClient
from .core.enrollment import EnrollmentError, enroll
from .collectors.fast import FastCollector
from .logging_setup import setup_logging

log = logging.getLogger("agent")


def _adapter_info() -> dict[str, str]:
    adapter = build_adapter()
    info = adapter.os_info()
    info["hostname"] = adapter.hostname()
    return info


def cmd_enroll(args: argparse.Namespace) -> int:
    cfg = AgentConfig.load(args.data_dir)
    cfg.server_url = args.server_url or cfg.server_url
    cfg.verify_tls = not args.insecure
    if getattr(args, "ca_file", None):
        cfg.ca_file = args.ca_file
    if getattr(args, "pin", None):
        cfg.server_pin_sha256 = args.pin
    if not cfg.server_url:
        print("error: --server-url is required", file=sys.stderr)
        return 2
    try:
        enroll(cfg, args.code, _adapter_info())
    except EnrollmentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"device_id": cfg.device_id, "data_dir": cfg.data_dir}))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = AgentConfig.load(args.data_dir)
    buffer = OfflineBuffer(cfg.data_dir)
    print(json.dumps({
        "version": __version__,
        "device_id": cfg.device_id,
        "server_url": cfg.server_url,
        "enrolled": bool(cfg.device_id and cfg.device_token),
        "data_dir": cfg.data_dir,
        "buffered_messages": buffer.count(),
        "buffer_bytes": buffer.size_bytes(),
        "hostname": _adapter_info()["hostname"],
        "hw_fingerprint": hardware_fingerprint(),
        "platform": platform.platform(),
    }, indent=2))
    return 0


async def _run(cfg: AgentConfig) -> None:
    adapter = build_adapter()
    fast = FastCollector(adapter)
    buffer = OfflineBuffer(cfg.data_dir)
    executor = CommandExecutor(adapter, log_path=str(Path(cfg.data_dir) / "logs" / "agent.log"))
    client = AgentClient(cfg, adapter, fast, buffer, executor)
    executor.on_refresh = client.request_refresh  # inventory.refresh / agent.refresh force recollection

    async def maintenance() -> None:
        while True:
            await asyncio.sleep(300)
            try:
                buffer.prune()
            except Exception:
                log.exception("buffer maintenance failed")

    from .core.watchdog import ResourceWatchdog, startup_delay
    delay = startup_delay(cfg.data_dir)
    if delay:
        log.error("crash loop detected (>=5 starts in 10 min): waiting %.0f s before starting", delay)
        await asyncio.sleep(delay)
    ResourceWatchdog().start()
    log.info("agent %s starting (device_id=%s)", __version__, cfg.device_id)
    await asyncio.gather(client.run(), maintenance())


def cmd_run(args: argparse.Namespace) -> int:
    cfg = AgentConfig.load(args.data_dir)
    setup_logging(cfg.data_dir, cfg.log_level)
    if args.server_url:
        cfg.server_url = args.server_url
    if args.code:
        try:
            enroll(cfg, args.code, _adapter_info())
        except EnrollmentError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    if not (cfg.device_id and cfg.device_token and cfg.server_url):
        print("error: agent is not enrolled; run `agent enroll --server-url ... --code ...`", file=sys.stderr)
        return 2
    try:
        asyncio.run(_run(cfg))
    except KeyboardInterrupt:
        print("stopped")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    """Register the agent as a service. Windows path is UNTESTED until CI proves it."""
    cfg = AgentConfig.load(args.data_dir)
    cfg.server_url = args.server_url or cfg.server_url
    if args.code:
        try:
            enroll(cfg, args.code, _adapter_info())
        except EnrollmentError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    if os.name == "nt":
        return _install_windows(cfg)
    return _install_systemd(cfg)


def _install_systemd(cfg: AgentConfig) -> int:
    unit = f"""[Unit]
Description=MrMonitorAgent (MrMonitor endpoint monitoring agent)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={sys.executable} -m agent run
Restart=always
RestartSec=5
WorkingDirectory={Path(__file__).resolve().parent.parent}

[Install]
WantedBy=default.target
"""
    if os.geteuid() == 0:
        # system-wide unit: starts at boot with no login session at all
        path = Path("/etc/systemd/system/servermonitoragent.service")
        path.write_text(unit.replace("WantedBy=default.target", "WantedBy=multi-user.target"),
                        encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True)
        r = subprocess.run(["systemctl", "enable", "--now", "servermonitoragent"],
                           capture_output=True, text=True)
        print(r.stdout or r.stderr or f"enabled {path}")
        return 0 if r.returncode == 0 else 1
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    path = unit_dir / "servermonitoragent.service"
    path.write_text(unit, encoding="utf-8")
    subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True)
    r = subprocess.run(["systemctl", "--user", "enable", "--now", "servermonitoragent"],
                       capture_output=True, text=True)
    linger = subprocess.run(["loginctl", "enable-linger", os.environ.get("USER", "")],
                            capture_output=True, text=True)
    print(r.stdout or r.stderr or f"enabled {path}")
    if linger.returncode != 0:
        print("warning: linger not enabled; the user unit starts only after login. "
              "Install as root for a boot-time system service.", file=sys.stderr)
    return 0 if r.returncode == 0 else 1


def _set_service_pythonpath(service_name: str, root: str) -> None:
    """pythonservice.exe runs with cwd=System32, so it cannot import the entry module
    by name unless the repo root is on the service's PYTHONPATH."""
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


def _install_windows(cfg: AgentConfig) -> int:
    """Install a real Windows service (pywin32 SCM handler). Requires elevation."""
    import subprocess

    from .winservice import write_entry_script

    entry = write_entry_script(cfg.data_dir)
    python = sys.executable
    result = subprocess.run(
        [python, str(entry), "--startup", "auto", "install"],
        capture_output=True, text=True)
    if result.returncode != 0:
        print(f"error: service install failed: {result.stderr or result.stdout}", file=sys.stderr)
        return 1
    _set_service_pythonpath("MrMonitorAgent", str(Path(__file__).resolve().parent.parent))
    # Restart on failure: 5s, 30s, 60s, daily counter reset.
    subprocess.run(["sc.exe", "failure", "MrMonitorAgent", "reset=", "86400",
                    "actions=", "restart/5000/restart/30000/restart/60000"],
                   capture_output=True, text=True)
    # Auto-start at boot, delayed so the agent does not race the network stack.
    subprocess.run(["sc.exe", "config", "MrMonitorAgent", "start=", "delayed-auto"],
                   capture_output=True, text=True)
    result = subprocess.run([python, str(entry), "start"], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"error: service start failed: {result.stderr or result.stdout}", file=sys.stderr)
        return 1
    print(f"service MrMonitorAgent installed and started (data dir: {cfg.data_dir})")
    return 0


def cmd_service(args: argparse.Namespace) -> int:
    """Windows service control: install/start/stop/restart/remove/status."""
    import subprocess

    if os.name != "nt":
        print("error: service control is Windows-only; use systemd on Linux", file=sys.stderr)
        return 1
    from .winservice import default_data_dir, write_entry_script

    data_dir = args.data_dir or default_data_dir()
    if args.action == "status":
        result = subprocess.run(["sc.exe", "query", "MrMonitorAgent"],
                                capture_output=True, text=True)
        print(result.stdout or result.stderr)
        return 0 if "RUNNING" in result.stdout else 3
    entry = write_entry_script(data_dir)
    action = "remove" if args.action == "uninstall" else args.action
    argv = [sys.executable, str(entry)]
    if action == "install":
        argv += ["--startup", "auto", "install"]
    else:
        argv.append(action)
    result = subprocess.run(argv, capture_output=True, text=True)
    out = (result.stdout + result.stderr).strip()
    if out:
        print(out)
    if action == "install" and result.returncode == 0:
        _set_service_pythonpath("MrMonitorAgent", str(Path(__file__).resolve().parent.parent))
        # Self-restart after a crash or a watchdog exit: 5 s, 30 s, 60 s; counter resets daily.
        subprocess.run(["sc.exe", "failure", "MrMonitorAgent", "reset=", "86400",
                        "actions=", "restart/5000/restart/30000/restart/60000"],
                       capture_output=True, text=True)
        subprocess.run(["sc.exe", "failureflag", "MrMonitorAgent", "1"], capture_output=True, text=True)
    return result.returncode


def cmd_uninstall(args: argparse.Namespace) -> int:
    """Manual uninstall from the command line. Covers both systemd scopes, and says what
    it did and did not remove instead of printing a bare "uninstalled"."""
    from .core import uninstall as uni

    if os.name == "nt":
        import subprocess

        subprocess.run(["sc.exe", "stop", uni.SERVICE_NAME], capture_output=True, text=True)
        result = subprocess.run(["sc.exe", "delete", uni.SERVICE_NAME],
                                capture_output=True, text=True)
        out = (result.stdout + result.stderr).strip()
        if out:
            print(out)
        print("data directory kept; delete it yourself for a clean removal")
        return 0 if result.returncode == 0 else 1
    import subprocess

    done: list[str] = []
    for scope in (["--user"], []):
        try:
            r = subprocess.run(["systemctl", *scope, "disable", "--now", uni.UNIT_NAME],
                               capture_output=True, text=True)
        except FileNotFoundError:
            print("systemctl not found: this machine has no systemd", file=sys.stderr)
            break
        if r.returncode == 0:
            done.append("systemctl " + " ".join([*scope, "disable", "--now", uni.UNIT_NAME]))
    removed: list[str] = []
    for path in (Path(os.path.expanduser(uni.USER_UNIT_DIR)) / f"{uni.UNIT_NAME}.service",
                 Path(uni.SYSTEM_UNIT_DIR) / f"{uni.UNIT_NAME}.service"):
        if path.exists():
            try:
                path.unlink()
                removed.append(str(path))
            except OSError as exc:
                print(f"could not remove {path}: {exc}", file=sys.stderr)
    for argv in (["systemctl", "--user", "daemon-reload"], ["systemctl", "daemon-reload"]):
        if argv[1] == "daemon-reload" and not removed:
            continue
        try:
            subprocess.run(argv, capture_output=True, text=True)
        except FileNotFoundError:
            break
    if not done and not removed:
        print("no agent service unit found: this agent is not installed as a service. "
              "Stop the running process yourself if it is still up.")
    for line in done:
        print(line)
    for path in removed:
        print(f"removed {path}")
    print(f"data directory kept: {AgentConfig.load(args.data_dir).data_dir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent", description="MrMonitorAgent")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--data-dir", default=None, help="agent data directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="exchange an enrollment code for a device token")
    p_enroll.add_argument("--server-url", required=True)
    p_enroll.add_argument("--code", required=True)
    p_enroll.add_argument("--insecure", action="store_true", help="skip TLS verification (dev only)")
    p_enroll.add_argument("--ca-file", default="", help="CA bundle to verify the server against")
    p_enroll.add_argument("--pin", default="", help="SHA-256 fingerprint of the server certificate to pin")
    p_enroll.set_defaults(func=cmd_enroll)

    p_run = sub.add_parser("run", help="run the agent in the foreground")
    p_run.add_argument("--server-url")
    p_run.add_argument("--code")
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="show local agent state")
    p_status.set_defaults(func=cmd_status)

    p_install = sub.add_parser("install", help="install and start the agent service")
    p_install.add_argument("--server-url")
    p_install.add_argument("--code")
    p_install.set_defaults(func=cmd_install)

    p_uninstall = sub.add_parser("uninstall", help="stop and remove the agent service")
    p_uninstall.set_defaults(func=cmd_uninstall)

    p_service = sub.add_parser("service", help="Windows service control (elevated)")
    p_service.add_argument("action", choices=["install", "start", "stop", "restart", "remove", "status"])
    p_service.add_argument("--data-dir", default=None, help="agent data dir (default: %%ProgramData%%\\MrMonitorAgent)")
    p_service.set_defaults(func=cmd_service)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.data_dir:
        os.environ["MRM_AGENT_DIR"] = args.data_dir
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
