from datetime import datetime, timedelta, timezone
from sqlalchemy import select
from tests.test_rbac import TestClient, app
from server.scheduler import digest as dg
from server.scheduler.shift import ShiftSchedule

S = ShiftSchedule()
UTC = timezone.utc
# 2026-12-02 07:30 Cairo (UTC+2 in winter) = 05:30 UTC


def test_not_due_before_0730_and_due_after():
    assert dg.due_local_date(datetime(2026, 12, 2, 5, 29, tzinfo=UTC), S) is None
    assert dg.due_local_date(datetime(2026, 12, 2, 5, 30, tzinfo=UTC), S) == "2026-12-02"


def test_idempotent_all_clear_late_and_open_alert():
    from server.db import Alert, Device, Digest, SessionLocal
    with TestClient(app):
        s = SessionLocal()
        s.query(Digest).delete(); s.query(Alert).delete(); s.query(Device).delete(); s.commit()
        sent = []
        t = datetime(2026, 12, 2, 5, 31, tzinfo=UTC)
        row = dg.run_if_due(s, t, S, deliver_fn=lambda b: sent.append(b) or {"email": "sent"})
        assert row and "No devices are enrolled" in row.body          # honest, not "all clear"
        assert dg.run_if_due(s, t + timedelta(minutes=5), S, deliver_fn=lambda b: sent.append(b) or {}) is None
        assert len(sent) == 1                                          # exactly once

        s.add(Device(id="dg-1", hostname="srv1", type="server", token_hash="z", revoked=False, status="online")); s.commit()
        row2 = dg.run_if_due(s, datetime(2026, 12, 3, 5, 30, tzinfo=UTC), S)
        assert row2.all_clear and "All clear" in row2.body

        s.add(Alert(device_id="dg-1", rule="disk_critical", severity="critical", state="open", dedupe_key="k1",
                    message="Disk C: has 3% free", opened_at=datetime(2026, 12, 3, 20, 0, tzinfo=UTC))); s.commit()
        row3 = dg.run_if_due(s, datetime(2026, 12, 4, 9, 0, tzinfo=UTC), S)       # server was down until 11:00 Cairo
        assert row3.delayed and "late" in row3.body and "Disk C: has 3% free" in row3.body and not row3.all_clear
        s.close()


def test_digest_api_lists_stored_digests():
    from tests.test_rbac import _login, _hdr
    with TestClient(app) as c:
        tok = _login(c)
        r = c.get("/api/v1/digests", headers=_hdr(tok))
        assert r.status_code == 200 and isinstance(r.json()["digests"], list)
        assert c.get("/api/v1/digests").status_code in (401, 403)


def test_digest_server_uptime_and_pcs_left_on():
    """Spec §9: servers table carries uptime %, exceptions include PCs left on after hours."""
    from server.db import Alert, Device, Digest, MetricSample, SessionLocal
    with TestClient(app):
        s = SessionLocal()
        s.query(Digest).delete(); s.query(Alert).delete(); s.query(MetricSample).delete()
        s.query(Device).delete(); s.commit()
        # window is the previous 24 h; a 24 h window at 5 s cadence = 17280 expected samples.
        end = datetime(2026, 12, 3, 5, 30, tzinfo=UTC)
        start = end - timedelta(hours=24)
        s.add_all([
            Device(id="dg-srv", hostname="srv1", type="server", token_hash="a", revoked=False, status="online"),
            Device(id="dg-pc-on", hostname="pc-on", type="user", token_hash="b", revoked=False, status="online"),
            Device(id="dg-pc-off", hostname="pc-off", type="user", token_hash="c", revoked=False, status="online"),
            Device(id="dg-pc-quiet", hostname="pc-quiet", type="user", token_hash="d", revoked=False, status="offline"),
        ])
        # server: half the window reporting -> ~50 %; PC left on: last sample 22:00 Cairo (20:00 UTC);
        # PC off: last sample inside work hours (13:00 Cairo = 11:00 UTC); quiet PC: no samples at all.
        s.add_all([MetricSample(device_id="dg-srv", ts=start + timedelta(seconds=5 * i),
                                received_at=start + timedelta(seconds=5 * i), seq=i)
                   for i in range(8640)])
        s.add(MetricSample(device_id="dg-pc-on", ts=datetime(2026, 12, 2, 20, 0, tzinfo=UTC),
                           received_at=datetime(2026, 12, 2, 20, 0, tzinfo=UTC)))
        s.add(MetricSample(device_id="dg-pc-off", ts=datetime(2026, 12, 2, 11, 0, tzinfo=UTC),
                           received_at=datetime(2026, 12, 2, 11, 0, tzinfo=UTC)))
        s.commit()
        body, clear = dg.build(s, start, end)
        assert not clear
        assert "srv1: online, 50.0% reporting" in body, body
        assert "PCs left on after hours: pc-on (last seen Wed 22:00)" in body, body
        assert "pc-off" not in body.split("PCs left on")[1].split("\n")[0]     # off during work hours
        left_line = body.split("PCs left on after hours: ")[1].split("\n")[0]
        assert "pc-quiet" not in left_line            # a silent PC is under "Not reporting", not "left on"
        assert "Not reporting: pc-quiet" in body
        # a server with no samples in the window says so instead of inventing 0 % uptime
        s.add(Device(id="dg-srv2", hostname="srv2", type="server", token_hash="e", revoked=False, status="online"))
        s.commit()
        body2, _ = dg.build(s, start, end)
        assert "srv2: online, no data in period" in body2, body2
        # this DB is shared across the suite: leave no seeded rows behind
        s.query(MetricSample).delete(); s.query(Digest).delete(); s.query(Alert).delete()
        s.query(Device).delete(); s.commit()
        s.close()


def test_digest_lists_failed_commands_and_they_break_all_clear():
    """Spec §9 exceptions: failed commands. A night with only a failed command is not 'All clear'."""
    from server.db import Alert, Command, Device, Digest, MetricSample, SessionLocal
    with TestClient(app):
        s = SessionLocal()
        s.query(Digest).delete(); s.query(Alert).delete(); s.query(MetricSample).delete()
        s.query(Command).delete(); s.query(Device).delete(); s.commit()
        end = datetime(2026, 12, 3, 5, 30, tzinfo=UTC)
        start = end - timedelta(hours=14)
        s.add(Device(id="dg-cmd", hostname="cmd-srv", type="server", token_hash="q", revoked=False,
                     status="online"))
        s.commit()
        body, clear = dg.build(s, start, end)
        assert clear and "Failed commands" not in body

        def cmd(cid, status, at):
            return Command(id=cid, device_id="dg-cmd", type="restart_service", status=status,
                           issued_at=at, expires_at=at + timedelta(minutes=5), nonce=cid, signature="x")
        s.add_all([cmd("c-ok", "done", start + timedelta(hours=1)),
                   cmd("c-bad", "failed", start + timedelta(hours=2)),
                   cmd("c-old", "failed", start - timedelta(hours=3))])      # before the window
        s.commit()
        body, clear = dg.build(s, start, end)
        assert not clear
        assert "Failed commands: 1" in body and "restart_service on cmd-srv failed" in body
        s.query(Command).delete(); s.query(Device).delete(); s.commit()
        s.close()
