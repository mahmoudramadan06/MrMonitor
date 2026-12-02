"""The "is an alert open" check is remembered when the answer is no, but a new alert must show at once."""
from tests.test_after_hours import _engine, _fake_device  # sets the test DB first
from tests.test_rbac import TestClient, app


def test_negative_answer_cached_and_cleared_when_alert_opens():
    import asyncio
    from unittest.mock import patch

    from server.alerts import engine as E
    from server.db import Alert, SessionLocal
    with TestClient(app):
        pass
    eng = _engine()
    key = "cache_rule:oc-1"
    E._NEG_CACHE.pop(key, None)
    assert E.AlertEngine._is_open(key) is False
    assert key in E._NEG_CACHE                       # remembered

    async def drive():
        with patch.object(eng, "_deliver_async", return_value=asyncio.sleep(0)):
            await eng._open(_fake_device("oc-1", dtype="server"), "cache_rule", "warning", "m",
                            __import__("server.db", fromlist=["utcnow"]).utcnow())
    asyncio.run(drive())
    assert key not in E._NEG_CACHE                    # cleared by the open
    assert E.AlertEngine._is_open(key) is True
    s = SessionLocal()
    s.query(Alert).filter(Alert.dedupe_key == key).delete(); s.commit(); s.close()
    E._NEG_CACHE.pop(key, None)
