"""Uninstall and restart helper scripts.

The agent cannot remove the service it is running under from inside that service, so
it writes a small script, starts it detached, and lets the script do the work after a
short delay. The delay gives the command result time to reach the server first.

Both scripts are built here as plain strings so they can be syntax-checked by tests
without ever running them.

What the script has to cope with, because the earlier version did not:
  * the agent may run as a systemd *user* unit, a systemd *system* unit, a Windows
    service, or not as a service at all (someone ran `python -m agent run` in a
    console). The old script only tried the user unit on POSIX and only the Windows
    service, so on the other two setups it removed nothing and the device stayed
    online while the operator believed it was uninstalled.
  * the data directory path may contain spaces or quotes, so it is shell-quoted
    rather than pasted between quotes.
"""
from __future__ import annotations

import os
import shlex
import tempfile
from pathlib import Path

WAIT_S = 5
SERVICE_NAME = "MrMonitorAgent"
UNIT_NAME = "servermonitoragent"

USER_UNIT_DIR = "~/.config/systemd/user"
SYSTEM_UNIT_DIR = "/etc/systemd/system"


def _kill_lines(pid: int | None, posix: bool) -> str:
    if not pid:
        return ""
    if posix:
        # the helper is a child of the agent, so signalling the agent does not stop us
        return (f"kill -TERM {pid} 2>/dev/null\n"
                f"sleep 2\n"
                f"kill -KILL {pid} 2>/dev/null\n")
    return f"taskkill /PID {pid} /F >nul 2>&1\r\n"


def posix_script(data_dir: str, pid: int | None = None, *, unit_name: str = UNIT_NAME,
                 wait_s: int = WAIT_S) -> str:
    """A /bin/sh script that removes the agent service, its unit files, this process,
    and the data directory. Every removal is best-effort: a step that does not apply
    (no system unit, no root) fails quietly and the rest still runs."""
    quoted_dir = shlex.quote(str(data_dir))
    return (
        "#!/bin/sh\n"
        f"sleep {int(wait_s)}\n"
        "# stop and disable whichever unit exists: user scope first (no root), then system\n"
        f"systemctl --user disable --now {unit_name} 2>/dev/null\n"
        f"systemctl disable --now {unit_name} 2>/dev/null\n"
        f"rm -f \"$HOME/.config/systemd/user/{unit_name}.service\"\n"
        f"rm -f {SYSTEM_UNIT_DIR}/{unit_name}.service 2>/dev/null\n"
        "systemctl --user daemon-reload 2>/dev/null\n"
        "systemctl daemon-reload 2>/dev/null\n"
        + _kill_lines(pid, True) +
        f"rm -rf {quoted_dir}\n"
        "rm -f \"$0\"\n"
    )


def windows_script(data_dir: str, pid: int | None = None, *,
                   service_name: str = SERVICE_NAME, wait_s: int = WAIT_S) -> str:
    """A cmd.exe script with the same job. The data directory is passed through
    MRM_DATA_DIR so a path with spaces needs no quoting here."""
    lines = [
        "@echo off",
        f"ping 127.0.0.1 -n {int(wait_s) + 1} >nul",
        f"sc.exe stop {service_name} >nul 2>&1",
        f"sc.exe delete {service_name} >nul 2>&1",
    ]
    if pid:
        # no /T: the helper itself is a child of the agent and must survive
        lines.append(f"taskkill /PID {int(pid)} /F >nul 2>&1")
    lines += ['rmdir /s /q "%MRM_DATA_DIR%" 2>nul', 'del "%~f0"']
    return "\r\n".join(lines) + "\r\n"


def restart_script(*, posix: bool, pid: int | None = None,
                   service_name: str = SERVICE_NAME, unit_name: str = UNIT_NAME,
                   wait_s: int = 3) -> str:
    if posix:
        return ("#!/bin/sh\n"
                f"sleep {int(wait_s)}\n"
                f"systemctl --user restart {unit_name} 2>/dev/null || "
                f"systemctl restart {unit_name} 2>/dev/null\n"
                "rm -f \"$0\"\n")
    lines = [
        "@echo off",
        f"ping 127.0.0.1 -n {int(wait_s) + 1} >nul",
        f"sc.exe stop {service_name} >nul 2>&1",
        f"sc.exe start {service_name} >nul 2>&1",
        'del "%~f0"',
    ]
    return "\r\n".join(lines) + "\r\n"


def write_helper(script: str, *, posix: bool, name: str = "mrmonitor_uninstall") -> str:
    """Write the script to the temp directory and make it executable on POSIX."""
    name = f"{name}.sh" if posix else f"{name}.cmd"
    path = os.path.join(tempfile.gettempdir(), name)
    if posix:
        Path(path).write_bytes(script.encode("utf-8"))
        os.chmod(path, 0o700)
    else:
        with open(path, "w", newline="") as fh:
            fh.write(script)
    return path


def service_scope(data_dir: str | None = None) -> str:
    """What the uninstall is actually removing, for the result the operator sees.
    Honest about the console case, where no service exists at all."""
    if os.name == "nt":
        return "windows-service"
    home_unit = Path(os.path.expanduser(USER_UNIT_DIR)) / f"{UNIT_NAME}.service"
    system_unit = Path(SYSTEM_UNIT_DIR) / f"{UNIT_NAME}.service"
    if system_unit.exists():
        return "systemd-system"
    if home_unit.exists():
        return "systemd-user"
    return "process-only"
