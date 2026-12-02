"""Shared stoppable runner: used by the Windows service; stops fast on demand."""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from .adapters import build_adapter
from .collectors.fast import FastCollector
from .commands.executor import CommandExecutor
from .config import AgentConfig
from .core.buffer import OfflineBuffer
from .core.client import AgentClient

log = logging.getLogger("agent.service")


async def run_agent_until_stopped(cfg: AgentConfig, service) -> None:
    """Run the agent until ``service.SvcStop`` calls client.stop() via the loop."""
    adapter = build_adapter()
    fast = FastCollector(adapter)
    buffer = OfflineBuffer(cfg.data_dir)
    executor = CommandExecutor(adapter, log_path=str(Path(cfg.data_dir) / "logs" / "agent.log"))
    client = AgentClient(cfg, adapter, fast, buffer, executor)
    service._client = client

    async def maintenance() -> None:
        while not client._stop.is_set():
            try:
                buffer.prune()
            except Exception:  # noqa: BLE001
                log.exception("buffer maintenance failed")
            try:
                await asyncio.wait_for(client._stop.wait(), 300)
            except asyncio.TimeoutError:
                pass

    from .core.watchdog import ResourceWatchdog, startup_delay
    delay = startup_delay(cfg.data_dir)
    if delay:
        log.error("crash loop detected (>=5 starts in 10 min): waiting %.0f s before starting", delay)
        try:
            await asyncio.wait_for(client._stop.wait(), delay)   # stays stoppable while backing off
        except asyncio.TimeoutError:
            pass
    ResourceWatchdog().start()
    run_task = asyncio.ensure_future(client.run())
    maint_task = asyncio.ensure_future(maintenance())
    service._loop = asyncio.get_running_loop()
    log.info("agent service starting (device_id=%s)", cfg.device_id)
    try:
        await client._stop.wait()
    finally:
        run_task.cancel()
        maint_task.cancel()
        await asyncio.gather(run_task, maint_task, return_exceptions=True)
    log.info("agent service stopped")
