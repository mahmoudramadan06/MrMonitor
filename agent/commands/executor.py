"""Allowlisted command execution. No shell strings, ever."""
from __future__ import annotations

import logging
import os
import time
from typing import Any, Callable

from ..adapters.base import OSAdapter

log = logging.getLogger("agent.commands")


class CommandExecutor:
    def __init__(self, adapter: OSAdapter, *, log_path: str | None = None,
                 data_dir: str | None = None,
                 on_refresh: Callable[[], None] | None = None) -> None:
        self.adapter = adapter
        self.log_path = log_path
        self.data_dir = data_dir or (str(os.path.dirname(os.path.dirname(log_path))) if log_path else ".")
        self.on_refresh = on_refresh
        self.handlers = {
            "process.kill": self._process_kill,
            "service.start": lambda p: self.adapter.service_action(p["name"], "start"),
            "service.stop": lambda p: self.adapter.service_action(p["name"], "stop"),
            "service.restart": lambda p: self.adapter.service_action(p["name"], "restart"),
            "agent.refresh": self._refresh,
            "agent.fetch_logs": self._fetch_logs,
            "inventory.refresh": self._refresh,
            "system.reboot": self._reboot,
            "program.start": self._program_start,
            "agent.restart": self._restart,
            "defender.scan": self._defender_scan,
            "defender.update_signatures": self._defender_signatures,
            "updates.install": self._updates_install,
            "agent.uninstall": self._uninstall,
        }

    def execute(self, command: dict[str, Any], timeout_s: float = 30.0) -> dict[str, Any]:
        handler = self.handlers.get(command["type"])
        started = time.time()
        if handler is None:
            return {"status": "rejected", "error": "no_handler", "started_at": started, "finished_at": time.time()}
        try:
            result = handler(command.get("params") or {})
            ok = bool(result.get("ok", True))
            return {
                "status": "done" if ok else "failed",
                "result": result,
                "error": None if ok else result.get("reason"),
                "started_at": started,
                "finished_at": time.time(),
            }
        except Exception as exc:  # a handler bug must not kill the agent
            log.exception("command failed: %s", command.get("type"))
            return {"status": "failed", "error": str(exc), "started_at": started, "finished_at": time.time()}

    # ------------------------------------------------------------------ handlers
    def _process_kill(self, params: dict[str, Any]) -> dict[str, Any]:
        return self.adapter.kill_process(int(params["pid"]), params.get("create_time"))

    def _refresh(self, _params: dict[str, Any]) -> dict[str, Any]:
        if self.on_refresh:
            self.on_refresh()
        return {"ok": True, "refreshed": True}

    def _fetch_logs(self, _params: dict[str, Any]) -> dict[str, Any]:
        if not self.log_path or not os.path.exists(self.log_path):
            return {"ok": False, "reason": "no_log_file"}
        with open(self.log_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 64 * 1024))
            tail = fh.read().decode("utf-8", "replace").splitlines()[-500:]
        return {"ok": True, "lines": tail}

    def _defender_scan(self, params: dict[str, Any]) -> dict[str, Any]:
        scan_type = str(params.get("scan_type") or "quick").lower()
        if scan_type not in ("quick", "full"):
            return {"ok": False, "reason": f"bad_scan_type:{scan_type}"}
        from . import ps_runner
        return ps_runner.run_script("defender_scan", self.data_dir, env={"MRM_SCAN_TYPE": scan_type})

    def _defender_signatures(self, _params: dict[str, Any]) -> dict[str, Any]:
        from . import ps_runner
        return ps_runner.run_script("defender_update_signatures", self.data_dir)

    def _updates_install(self, params: dict[str, Any]) -> dict[str, Any]:
        # Agent-side last line of defense: the hostname signed into the command must be
        # this machine, and a WSUS-managed machine is report-only (its admin approves).
        import socket
        if str(params.get("confirm_hostname", "")).strip().lower() != socket.gethostname().lower():
            return {"ok": False, "reason": "refused:hostname_mismatch"}
        mgmt_fn = getattr(self.adapter, "update_management", None)
        if callable(mgmt_fn):
            mgmt = mgmt_fn()
            if mgmt.get("report_only"):
                return {"ok": False,
                        "reason": f"refused:wsus_managed ({mgmt.get('wsus_server') or 'server unknown'})"}
        from . import ps_runner
        return ps_runner.run_script("updates_install", self.data_dir)

    def _reboot(self, params: dict[str, Any]) -> dict[str, Any]:
        # Second guard on the endpoint itself: the signed hostname must match this machine.
        import socket
        if str(params.get("confirm_hostname", "")).strip().lower() != socket.gethostname().lower():
            return {"ok": False, "reason": "refused:hostname_mismatch"}
        return self.adapter.reboot(delay_s=60)

    def _program_start(self, params: dict[str, Any]) -> dict[str, Any]:
        """Start an allowlisted executable. The allowlist is enforced server-side before
        signing; here we only launch: absolute path, must exist, no shell, detached."""
        import subprocess
        path = str(params.get("path") or "")
        if not os.path.isabs(path):
            return {"ok": False, "reason": "refused:path_not_absolute"}
        if not os.path.isfile(path):
            return {"ok": False, "reason": "refused:path_not_found"}
        try:
            if os.name == "nt":
                proc = subprocess.Popen([path], creationflags=0x00000008 | 0x00000200,
                                        close_fds=True)  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            else:
                proc = subprocess.Popen([path], start_new_session=True,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"ok": True, "pid": proc.pid, "path": path}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": f"start_failed: {exc}"}

    def _uninstall(self, _params: dict[str, Any]) -> dict[str, Any]:
        """Remove the agent from this machine, after the result has had time to reach the
        server: a detached helper removes the service (whichever scope it was installed
        in), stops this process if it is not running as a service, and deletes the data
        directory."""
        import subprocess
        from ..core import uninstall as uni

        posix = os.name != "nt"
        scope = uni.service_scope(self.data_dir)
        script = (uni.posix_script(self.data_dir, os.getpid()) if posix
                  else uni.windows_script(self.data_dir, os.getpid()))
        helper = uni.write_helper(script, posix=posix)
        if posix:
            subprocess.Popen([helper], start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            env = dict(os.environ)
            env["MRM_DATA_DIR"] = self.data_dir
            subprocess.Popen(["cmd.exe", "/c", helper], env=env,
                             creationflags=0x00000008, close_fds=True)
        note = ("agent stops answering once the service is removed; the device will show offline"
                if scope != "process-only" else
                "no service unit was found, so the helper stops this process directly; "
                "the device will show offline")
        return {"ok": True, "uninstall_scheduled_in_s": uni.WAIT_S, "service_scope": scope,
                "note": note}

    def _restart(self, _params: dict[str, Any]) -> dict[str, Any]:
        """Restart the agent service via a detached helper: the service cannot restart
        itself from inside, so a helper waits, stops and starts it. Both unit scopes are
        tried, so a system-wide install restarts too."""
        import subprocess
        from ..core import uninstall as uni

        posix = os.name != "nt"
        script = uni.restart_script(posix=posix)
        helper = uni.write_helper(script, posix=posix, name="mrmonitor_restart")
        if posix:
            subprocess.Popen([helper], start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(["cmd.exe", "/c", helper], creationflags=0x00000008, close_fds=True)
        return {"ok": True, "restart_scheduled_in_s": 3}

