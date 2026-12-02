"""Quiet hours + reminders (server/alerts/notify_policy.py)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from server.alerts.notify_policy import MAX_REMINDERS, due, hold_now, in_window, tick

# 2026-12-01 is in Cairo standard time (UTC+2): 20:00Z = 22:00 local, 00:30Z = 02:30 local.
NIGHT = datetime(2026, 12, 1, 20, 0, tzinfo=timezone.utc)      # 22:00 Cairo
LATE = datetime(2026, 12, 2, 0, 30, tzinfo=timezone.utc)       # 02:30 Cairo
DAY = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)        # 12:00 Cairo


def test_window_wraps_midnight_and_empty_is_never():
    assert in_window(NIGHT, "22:00-06:00") and in_window(LATE, "22:00-06:00")
    assert not in_window(DAY, "22:00-06:00")
    assert not in_window(NIGHT, "") and not in_window(NIGHT, "10:00-10:00")
    assert in_window(DAY, "09:00-13:00") and not in_window(NIGHT, "09:00-13:00")


def test_critical_is_never_held():
    assert hold_now("warning", "22:00-06:00", NIGHT)
    assert not hold_now("critical", "22:00-06:00", NIGHT)
    assert not hold_now("warning", "22:00-06:00", DAY)


def _alert(**kw):
    base = dict(state="open", severity="warning", last_notified_at=None, notify_count=0)
    base.update(kw)
    return SimpleNamespace(**base)


def test_due_logic():
    w = "22:00-06:00"
    # held warning: stays held in quiet hours, goes out once quiet ends
    assert due(_alert(), w, 0, NIGHT) is None
    assert due(_alert(), w, 0, DAY) == "deferred"
    assert due(_alert(severity="critical"), w, 0, NIGHT) == "deferred"
    # reminders
    sent = DAY - timedelta(minutes=31)
    assert due(_alert(last_notified_at=sent, notify_count=1), w, 30, DAY) == "reminder"
    assert due(_alert(last_notified_at=sent, notify_count=1), w, 0, DAY) is None            # off
    assert due(_alert(last_notified_at=DAY - timedelta(minutes=5), notify_count=1), w, 30, DAY) is None
    assert due(_alert(last_notified_at=NIGHT - timedelta(minutes=40), notify_count=1), w, 30, NIGHT) is None  # warning, quiet
    assert due(_alert(severity="critical", last_notified_at=NIGHT - timedelta(minutes=40), notify_count=1),
               w, 30, NIGHT) == "reminder"
    assert due(_alert(last_notified_at=sent, notify_count=MAX_REMINDERS + 1), w, 30, DAY) is None  # capped
    # acknowledged / resolved never notify
    assert due(_alert(state="ack"), w, 30, DAY) is None and due(_alert(state="resolved"), w, 30, DAY) is None


def test_tick_sends_deferred_then_reminders_and_stops_on_ack():
    from fastapi.testclient import TestClient
    from server import settings
    from server.db import Alert, SessionLocal, utcnow
    from server.main import app
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        s.query(Alert).filter(Alert.dedupe_key.like("qr:%")).delete(synchronize_session=False)
        # alerts left open by other tests in the shared DB must not be swept into the counts
        s.query(Alert).filter(Alert.state == "open").update(
            {"last_notified_at": utcnow() + timedelta(days=30), "notify_count": 1}, synchronize_session=False)
        settings.set_threshold(s, "quiet_hours", "22:00-06:00")
        settings.set_threshold(s, "reminder_minutes", "30")
        s.commit()
        a = Alert(device_id=None, rule="qr_rule", severity="warning", state="open",
                  dedupe_key="qr:1", message="disk low", opened_at=utcnow())
        s.add(a); s.commit()
        sent = []
        fake = lambda host, rule, sev, msg, at: sent.append(msg) or {"email": "skipped", "telegram": "sent"}

        assert tick(s, NIGHT, deliver=fake) == {"deferred": 0, "reminder": 0}       # held overnight
        assert tick(s, DAY, deliver=fake)["deferred"] == 1                          # sent when quiet ends
        assert sent[-1].startswith("[held during quiet hours]")
        assert tick(s, DAY + timedelta(minutes=10), deliver=fake) == {"deferred": 0, "reminder": 0}
        assert tick(s, DAY + timedelta(minutes=31), deliver=fake)["reminder"] == 1  # reminder due
        assert sent[-1].startswith("[reminder 1]")
        s.refresh(a); a.state = "ack"; s.commit()
        assert tick(s, DAY + timedelta(hours=3), deliver=fake) == {"deferred": 0, "reminder": 0}
        assert len(sent) == 2
    finally:
        s.query(Alert).filter(Alert.dedupe_key.like("qr:%")).delete(synchronize_session=False)
        settings.set_threshold(s, "quiet_hours", "")
        settings.set_threshold(s, "reminder_minutes", "0")
        s.commit(); s.close()


def test_settings_validation():
    import pytest
    from server import settings
    from server.db import SessionLocal
    s = SessionLocal()
    try:
        with pytest.raises(ValueError):
            settings.set_threshold(s, "quiet_hours", "late-night")
        with pytest.raises(ValueError):
            settings.set_threshold(s, "reminder_minutes", "2")
    finally:
        s.rollback(); s.close()
