"""Rollups + tiered retention: raw -> 5-minute buckets before raw rows are pruned."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from server.config import RAW_RETENTION_H
from server.db import MetricRollup, MetricSample, SessionLocal
from server.main import app
from server.rollup import BUCKET_S, apply_retention, rollup_before


def _clean(s):
    s.query(MetricSample).filter(MetricSample.device_id.like("rollup-%")).delete()
    s.query(MetricRollup).filter(MetricRollup.device_id.like("rollup-%")).delete()
    s.commit()


def _add(s, dev, ts, cpu, ram=10.0, disk=50.0):
    s.add(MetricSample(device_id=dev, ts=ts, cpu=cpu, ram=ram, disk=disk, net_rx=1.0, net_tx=2.0))


def test_rollup_aggregates_then_prunes_and_is_idempotent():
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        _clean(s)
        now = datetime.now(timezone.utc)
        base = (now - timedelta(hours=RAW_RETENTION_H + 5)).replace(second=0, microsecond=0)
        base -= timedelta(minutes=base.minute % 5)          # bucket aligned
        for i, cpu in enumerate([10.0, 20.0, 60.0]):
            _add(s, "rollup-a", base + timedelta(seconds=30 * i), cpu)
        _add(s, "rollup-a", base + timedelta(seconds=BUCKET_S + 5), 40.0)   # next bucket
        fresh = now - timedelta(minutes=1)
        _add(s, "rollup-a", fresh, 99.0)                                    # inside retention
        s.commit()

        res = apply_retention(s, now)
        assert res["buckets_created"] == 2 and res["raw_deleted"] == 4
        rows = s.query(MetricRollup).filter_by(device_id="rollup-a").order_by(MetricRollup.bucket).all()
        assert rows[0].samples == 3 and rows[0].cpu_avg == 30.0 and rows[0].cpu_max == 60.0
        assert rows[1].samples == 1 and rows[1].cpu_max == 40.0
        # the fresh raw row survives, untouched
        assert s.query(MetricSample).filter_by(device_id="rollup-a").count() == 1

        # second run: nothing new, nothing duplicated
        res2 = apply_retention(s, now)
        assert res2["buckets_created"] == 0 and res2["raw_deleted"] == 0
        assert s.query(MetricRollup).filter_by(device_id="rollup-a").count() == 2
    finally:
        _clean(s)
        s.close()


def test_incomplete_bucket_is_not_rolled_up():
    s = SessionLocal()
    try:
        _clean(s)
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=RAW_RETENTION_H)
        _add(s, "rollup-b", cutoff - timedelta(seconds=1), 5.0)    # straddles the cutoff bucket edge
        s.commit()
        rollup_before(s, cutoff)
        edge_ok = s.query(MetricRollup).filter_by(device_id="rollup-b").count()
        # the sample is in the bucket containing the cutoff, which is still filling: not rolled
        assert edge_ok == 0
        assert s.query(MetricSample).filter_by(device_id="rollup-b").count() == 1
    finally:
        _clean(s)
        s.close()


def test_rollup_retention_drops_old_buckets():
    s = SessionLocal()
    try:
        _clean(s)
        now = datetime.now(timezone.utc)
        s.add(MetricRollup(device_id="rollup-c", bucket=now - timedelta(days=200), samples=1, cpu_avg=1.0))
        s.add(MetricRollup(device_id="rollup-c", bucket=now - timedelta(days=5), samples=1, cpu_avg=2.0))
        s.commit()
        res = apply_retention(s, now)
        assert res["rollups_deleted"] >= 1
        left = s.query(MetricRollup).filter_by(device_id="rollup-c").all()
        assert len(left) == 1 and left[0].cpu_avg == 2.0
    finally:
        _clean(s)
        s.close()


def test_device_events_pruned_by_retention_setting_and_audit_untouched():
    """Spec §12.12: events older than events_retention_days go; 0 keeps all; audit rows never go."""
    from server import settings as st
    from server.db import AuditLog, DeviceEvent
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        s.query(DeviceEvent).filter(DeviceEvent.device_id == "ev-ret").delete()
        for age_d in (200, 100, 10):
            s.add(DeviceEvent(device_id="ev-ret", event_type="usb.inserted", ts=now - timedelta(days=age_d)))
        s.add(AuditLog(actor="t", actor_type="user", action="x", result="ok"))
        s.commit()
        audit_before = s.query(AuditLog).count()
        st.set_threshold(s, "events_retention_days", "0"); s.commit()
        assert apply_retention(s, now)["events_deleted"] == 0                       # 0 = keep forever
        st.set_threshold(s, "events_retention_days", "90"); s.commit()
        assert apply_retention(s, now)["events_deleted"] == 2                       # 200 d and 100 d go
        assert s.query(DeviceEvent).filter_by(device_id="ev-ret").count() == 1
        assert s.query(AuditLog).count() == audit_before
        try:
            st.set_threshold(s, "events_retention_days", "3")
            assert False, "too short must be refused"
        except ValueError:
            pass
    finally:
        s.rollback()
        s.query(DeviceEvent).filter(DeviceEvent.device_id == "ev-ret").delete()
        s.query(AuditLog).filter(AuditLog.actor == "t", AuditLog.action == "x").delete()
        st.set_threshold(s, "events_retention_days", "90"); s.commit(); s.close()


def test_history_retention_prunes_only_closed_rows_and_defaults_off():
    from server import settings as st
    from server.db import Alert, Command
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        old, recent = now - timedelta(days=100), now - timedelta(days=5)
        s.add_all([
            Alert(device_id=None, rule="hr-old-resolved", severity="warning", state="resolved", message="m",
                  dedupe_key="hr1", opened_at=old, resolved_at=old),
            Alert(device_id=None, rule="hr-old-open", severity="warning", state="open", message="m",
                  dedupe_key="hr2", opened_at=old),
            Alert(device_id=None, rule="hr-new-resolved", severity="warning", state="resolved", message="m",
                  dedupe_key="hr3", opened_at=recent, resolved_at=recent)])
        for cid, status in (("hr-c1", "done"), ("hr-c2", "pending")):
            s.add(Command(id=cid, device_id="d", type="ping", params={}, status=status, issued_at=old,
                          expires_at=old, nonce=cid, signature="x"))
        s.commit()
        assert apply_retention(s, now)["alerts_deleted"] == 0                      # default 0 = keep everything
        st.set_threshold(s, "history_retention_days", "90"); s.commit()
        res = apply_retention(s, now)
        assert res["alerts_deleted"] == 1 and res["commands_deleted"] == 1
        rules = {a.rule for a in s.query(Alert).filter(Alert.rule.like("hr-%")).all()}
        assert rules == {"hr-old-open", "hr-new-resolved"}                         # open and recent survive
        assert s.get(Command, "hr-c2") is not None and s.get(Command, "hr-c1") is None   # pending survives
    finally:
        s.rollback()
        s.query(Alert).filter(Alert.rule.like("hr-%")).delete(synchronize_session=False)
        s.query(Command).filter(Command.id.like("hr-c%")).delete(synchronize_session=False)
        st.set_threshold(s, "history_retention_days", "0"); s.commit(); s.close()


def test_old_snapshots_pruned_but_newest_per_device_kept():
    from server import settings as st
    from server.db import Device, InventorySnapshot, UpdatesSnapshot
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        if s.get(Device, "snp-1") is None:
            s.add(Device(id="snp-1", hostname="snp-1", type="user", token_hash="x", revoked=False))
            s.commit()
        for i, age in enumerate((900, 500, 400)):
            s.add(InventorySnapshot(device_id="snp-1", received_at=now - timedelta(days=age),
                                    content_hash=f"snp{i}", hardware={}, software_count=0, software=[]))
            s.add(UpdatesSnapshot(device_id="snp-1", received_at=now - timedelta(days=age),
                                  content_hash=f"snpu{i}", pending_count=0, updates=[]))
        s.commit()
        st.set_threshold(s, "snapshot_retention_days", "0"); s.commit()
        assert apply_retention(s, now)["snapshots_deleted"] == 0
        st.set_threshold(s, "snapshot_retention_days", "365"); s.commit()
        assert apply_retention(s, now)["snapshots_deleted"] >= 4        # two old ones of each kind
        left = s.query(InventorySnapshot).filter_by(device_id="snp-1").all()
        assert len(left) == 1 and left[0].content_hash == "snp2"        # newest survives even though > 365 d
    finally:
        s.rollback()
        s.query(InventorySnapshot).filter_by(device_id="snp-1").delete()
        s.query(UpdatesSnapshot).filter_by(device_id="snp-1").delete()
        s.query(Device).filter_by(id="snp-1").delete()
        st.set_threshold(s, "snapshot_retention_days", "365"); s.commit(); s.close()
