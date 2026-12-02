"""Agent outdated (spec §8, info)."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_rbac import TestClient, app


def test_agent_outdated_opens_resolves_and_skips_unknown_versions():
    from server.alerts.engine import AlertEngine
    from server.db import Alert, SessionLocal
    from server.realtime.hub import DashboardHub
    with TestClient(app):
        s = SessionLocal()
        e = AlertEngine(DashboardHub())

        def dev(version):
            return SimpleNamespace(id="ov-1", hostname="ov-1", type="user", ip_address=None, agent_version=version)

        def open_alerts():
            return s.query(Alert).filter(Alert.device_id == "ov-1", Alert.rule == "agent_outdated",
                                         Alert.state != "resolved").all()

        async def run(version, current):
            from datetime import datetime, timezone
            with patch.object(e, "_deliver_async", return_value=asyncio.sleep(0)):
                await e._evaluate_agent_version(dev(version), {"agent_current_version": current},
                                                datetime.now(timezone.utc))
        try:
            asyncio.run(run("0.1.0", ""));      assert open_alerts() == []      # feature off by default
            asyncio.run(run(None, "0.2.0"));    assert open_alerts() == []      # unknown version: skipped
            asyncio.run(run("weird", "0.2.0")); assert open_alerts() == []      # unparsable: skipped
            asyncio.run(run("0.1.9", "0.2.0"))
            fired = open_alerts()
            assert len(fired) == 1 and fired[0].severity == "info" and "0.1.9" in fired[0].message
            asyncio.run(run("0.1.9", "0.2.0")); assert len(open_alerts()) == 1  # no duplicate
            asyncio.run(run("0.2", "0.2.0"));   assert open_alerts() == []      # 0.2 == 0.2.0: resolved
            asyncio.run(run("0.10.0", "0.9.0")); assert open_alerts() == []     # numeric, not string, compare
        finally:
            s.query(Alert).filter(Alert.device_id == "ov-1").delete(); s.commit(); s.close()


def test_agent_current_version_setting_is_validated():
    from tests.test_rbac import _hdr, _login
    with TestClient(app) as c:
        h = _hdr(_login(c))
        r = c.put("/api/v1/settings/thresholds", headers=h, json={"agent_current_version": "not a version"})
        assert r.status_code == 422
        try:
            r = c.put("/api/v1/settings/thresholds", headers=h, json={"agent_current_version": "0.2.0"})
            assert r.status_code == 200
        finally:
            c.put("/api/v1/settings/thresholds", headers=h, json={"agent_current_version": ""})
