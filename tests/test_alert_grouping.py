"""Alert storm grouping (spec §8): past N messages a minute, the rest become one summary."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def test_storm_is_grouped_critical_bypasses_and_flush_sends_one_summary():
    from server.alerts.engine import AlertEngine
    from server.realtime.hub import DashboardHub
    sent = []

    def fake_deliver(hostname, rule, severity, message, opened_at, **kw):
        sent.append((hostname, rule, severity, message))
        return {"email": "sent", "telegram": "skipped:not_configured"}

    with TestClient(app):
        e = AlertEngine(DashboardHub())
        now = datetime.now(timezone.utc)

        async def drive():
            with patch("server.alerts.deliver.deliver", fake_deliver), \
                    patch.object(e, "GROUP_WINDOW_S", 0.2):
                for i in range(14):                                  # 14 warnings in one minute
                    await e._deliver_async(SimpleNamespace(id=f"g{i}", hostname=f"pc{i}"), "cpu_high",
                                           "warning", "x", now)
                await e._deliver_async(SimpleNamespace(id="gc", hostname="srv"), "disk_critical",
                                       "critical", "full", now)       # critical goes out at once
                before_flush = list(sent)
                await asyncio.sleep(0.5)                              # window ends, summary goes out
                return before_flush

        before = asyncio.run(drive())
        individual = [s for s in before if s[1] != "alert_storm"]
        assert len([s for s in individual if s[1] == "cpu_high"]) == 10   # default limit
        assert any(s[1] == "disk_critical" for s in individual)           # critical not held
        summaries = [s for s in sent if s[1] == "alert_storm"]
        assert len(summaries) == 1 and "4 further alerts" in summaries[0][3]
        assert "pc10: cpu_high" in summaries[0][3]
