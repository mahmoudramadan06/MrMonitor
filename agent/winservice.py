"""Windows service wrapper for the agent (pywin32 ServiceFramework).

A plain `python -m agent run` cannot be a Windows service: the Service Control
Manager expects the process to register a control handler within 30 seconds
and kills it with error 1053 if it does not. This module provides a real
service class. Installation goes through a generated entry script (see
`write_entry_script`) so the service process can import the agent package from
a checkout anywhere on disk.
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

def default_data_dir() -> str:
    base = os.environ.get("ProgramData") or r"C:\ProgramData"
    return os.environ.get("MRM_AGENT_DIR") or str(Path(base) / "MrMonitorAgent")


ENTRY_TEMPLATE = '''import asyncio
import os
import sys

sys.path.insert(0, {root!r})

# A service process has no console: sys.stdout/stderr are None, and anything that
# calls .isatty() (uvicorn, some loggers) then crashes the service. Give them a file.
if sys.stdout is None or sys.stderr is None:
    import tempfile
    try:
        _stream = open(os.path.join(tempfile.gettempdir(), "mrmonitor-agent-service.out"), "a", buffering=1)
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


class MrMonitorAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "MrMonitorAgent"
    _svc_display_name_ = "MrMonitorAgent"
    _svc_description_ = "Endpoint monitoring agent for the MrMonitor platform."

    def __init__(self, args):
        super().__init__(args)
        self.stop_handle = win32event.CreateEvent(None, 0, 0, None)
        self._client = None
        self._loop = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_handle)
        client, loop = self._client, self._loop
        if client is not None and loop is not None:
            loop.call_soon_threadsafe(client.stop)

    def SvcDoRun(self):
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
        try:
            from agent.config import AgentConfig
            from agent.logging_setup import setup_logging
            from agent.service_runner import run_agent_until_stopped

            cfg = AgentConfig.load({data_dir!r})
            setup_logging(cfg.data_dir, cfg.log_level)
            # The SCM calls SvcDoRun from a non-main thread; the default Proactor loop installs a
            # signal wakeup fd and fails there. The agent never uses asyncio subprocesses, so the
            # selector loop is safe in any thread.
            loop = asyncio.SelectorEventLoop()
            try:
                asyncio.set_event_loop(loop)
                loop.run_until_complete(run_agent_until_stopped(cfg, self))
            finally:
                loop.close()
        except Exception:
            import traceback
            servicemanager.LogErrorMsg("agent crashed: " + traceback.format_exc())
            raise
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STOPPED, (self._svc_name_, ""))


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(MrMonitorAgentService)
'''


def write_entry_script(data_dir: str) -> Path:
    """Write the self-contained script pythonservice.exe imports (service class lives in it,
    so SCM can import it without the agent package being on the service's sys.path)."""
    root = Path(__file__).resolve().parent.parent
    path = Path(data_dir) / "_service_entry.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(ENTRY_TEMPLATE.format(root=str(root), data_dir=str(data_dir)))
    return path
