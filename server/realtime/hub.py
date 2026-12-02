"""WebSocket connection managers for agents and dashboards."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from fastapi import WebSocket

log = logging.getLogger("sme.hub")


class AgentHub:
    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}
        self._lock = asyncio.Lock()

    async def connect(self, device_id: str, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            old = self._connections.get(device_id)
            self._connections[device_id] = ws
        if old is not None:
            try:
                await old.close(code=4000)
            except Exception:
                pass

    async def disconnect(self, device_id: str, ws: WebSocket) -> None:
        async with self._lock:
            if self._connections.get(device_id) is ws:
                self._connections.pop(device_id, None)

    def is_connected(self, device_id: str) -> bool:
        return device_id in self._connections

    def connected_ids(self) -> list[str]:
        return list(self._connections)

    async def send(self, device_id: str, message: dict[str, Any]) -> bool:
        ws = self._connections.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_text(json.dumps(message))
            return True
        except Exception:
            await self.disconnect(device_id, ws)
            return False


    async def broadcast(self, message: dict[str, Any]) -> int:
        """Send to every connected agent; returns how many accepted it."""
        sent = 0
        for device_id in self.connected_ids():
            if await self.send(device_id, message):
                sent += 1
        return sent


class DashboardHub:
    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._clients.discard(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        if not self._clients:
            return
        text = json.dumps(message)
        dead: list[WebSocket] = []
        for ws in list(self._clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._clients.discard(ws)

    @property
    def count(self) -> int:
        return len(self._clients)
