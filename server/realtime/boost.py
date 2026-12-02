"""Viewer boost: while someone watches a device, ask its agent for fast heartbeats.

The dashboard sends {"type":"watch","device_id":...} every ~20 s while a device page is
open. We forward a rate message to that agent at most once per RENEW_S; the agent
reverts to its baseline by itself when the TTL lapses, so a closed tab or a crashed
browser needs no cleanup.
"""
from __future__ import annotations

import time

from ..config import BOOST_FAST_S, BOOST_TTL_S

RENEW_S = 20.0


class BoostForwarder:
    def __init__(self) -> None:
        self._last: dict[str, float] = {}

    async def watch(self, hub, device_id: str, now: float | None = None) -> bool:
        """Forward a boost to the agent if one is connected and the last one is stale."""
        now = time.monotonic() if now is None else now
        if now - self._last.get(device_id, -1e9) < RENEW_S:
            return False
        sent = await hub.send(device_id, {"type": "rate", "fast_interval_s": BOOST_FAST_S,
                                          "ttl_s": BOOST_TTL_S})
        if sent:
            self._last[device_id] = now
        return sent
