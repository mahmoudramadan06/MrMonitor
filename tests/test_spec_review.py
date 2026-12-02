"""Spec acceptance items that had no test of their own.

Written during the spec-vs-code review pass. Each test here covers a claim the spec makes
in its acceptance demo or testing strategy that the suite did not check before:

  * a server that was down comes back with a record of the gap (§19.8 item 4)
  * hostile text in a hostname is stored and returned as data, never executed or
    interpreted (§16 testing strategy: XSS and SQL injection through hostnames)
  * a report download path cannot be walked out of (§16: path traversal on download)
"""
from datetime import datetime, timedelta, timezone

import pytest


def _iso(delta_minutes: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=delta_minutes)).isoformat()


# ------------------------------------------------------------------ server gap
def _reset_start_mark(value: str | None):
    from server.db import SessionLocal, Setting
    s = SessionLocal()
    row = s.get(Setting, "server_last_started_at")
    if row is None:
        s.add(Setting(key="server_last_started_at", value=value))
    else:
        row.value = value
    s.commit()
    s.close()


def test_a_long_restart_is_recorded_in_the_audit_log():
    from server.db import AuditLog, SessionLocal
    from server.main import _record_server_gap
    from tests.test_rbac import TestClient, app

    with TestClient(app):
        pass
    _reset_start_mark(_iso(-10))
    _record_server_gap()

    s = SessionLocal()
    rows = (s.query(AuditLog).filter(AuditLog.action == "server.gap")
            .order_by(AuditLog.id.desc()).all())
    assert rows, "a ten minute outage must leave a record"
    assert rows[0].params["down_seconds"] >= 590
    assert rows[0].actor_type == "system"
    s.close()


def test_a_short_restart_is_not_an_incident():
    from server.db import AuditLog, SessionLocal
    from server.main import _record_server_gap
    from tests.test_rbac import TestClient, app

    with TestClient(app):
        pass
    _reset_start_mark(_iso(-1))
    s = SessionLocal()
    before = s.query(AuditLog).filter(AuditLog.action == "server.gap").count()
    s.close()
    _record_server_gap()
    s = SessionLocal()
    after = s.query(AuditLog).filter(AuditLog.action == "server.gap").count()
    s.close()
    assert after == before


def test_first_start_records_no_gap():
    from server.db import AuditLog, SessionLocal
    from server.main import _record_server_gap

    s = SessionLocal()
    from server.db import Setting
    row = s.get(Setting, "server_last_started_at")
    if row is not None:
        s.delete(row)
        s.commit()
    before = s.query(AuditLog).filter(AuditLog.action == "server.gap").count()
    s.close()
    _record_server_gap()
    s = SessionLocal()
    assert s.query(AuditLog).filter(AuditLog.action == "server.gap").count() == before
    assert s.get(Setting, "server_last_started_at") is not None
    s.close()


# ------------------------------------------------------- hostile hostnames
HOSTILE = [
    "<script>alert('xss')</script>",
    "'; DROP TABLE devices; --",
    'name"><img src=x onerror=alert(1)>',
]


def test_hostile_hostnames_are_stored_and_returned_as_data():
    from server.db import Device, SessionLocal
    from tests.test_rbac import TestClient, app, _login, _hdr

    with TestClient(app) as c:
        s = SessionLocal()
        for i, host in enumerate(HOSTILE):
            did = f"hostile-{i}"
            if s.get(Device, did) is None:
                s.add(Device(id=did, hostname=host, type="user", token_hash=f"t{i}", revoked=False))
        s.commit()
        s.close()

        admin = _login(c)
        r = c.get("/api/v1/devices", headers=_hdr(admin))
        assert r.status_code == 200
        hostnames = [d["hostname"] for d in r.json()["devices"]]
        for host in HOSTILE:
            assert host in hostnames, "the hostname must come back exactly as stored"

        # search treats the same text as a plain query, not as syntax
        s = c.get("/api/v1/search", params={"q": "DROP TABLE"}, headers=_hdr(admin))
        assert s.status_code == 200

        s = SessionLocal()
        assert s.get(Device, "hostile-0") is not None, "the table is still there"
        s.close()


# --------------------------------------------------------- download traversal
@pytest.mark.parametrize("job_id", ["../../etc/passwd", "..%2f..%2fetc%2fpasswd", "nope"])
def test_report_download_cannot_leave_the_report_directory(job_id):
    from tests.test_rbac import TestClient, app, _login, _hdr

    with TestClient(app) as c:
        admin = _login(c)
        r = c.get(f"/api/v1/reports/jobs/{job_id}/download", headers=_hdr(admin))
        assert r.status_code == 404
        assert b"root:" not in r.content


# ------------------------------------------------- PDF chart values vs the database
def test_report_rows_and_chart_values_match_the_samples_in_the_database():
    """§16 Phase 5 accept: "chart values match the DB". The report is built from
    collect_report_data, so the numbers it hands the chart are what the test checks,
    recomputed independently from the rows it seeded."""
    from datetime import timedelta, timezone

    from server.db import Device, MetricSample, SessionLocal
    from server.reports.report_pdf import collect_report_data

    from tests.test_rbac import TestClient, app

    with TestClient(app):
        pass
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(days=7)
    seeded = {"pdf-a": [], "pdf-b": []}
    s = SessionLocal()
    for name in seeded:
        if s.get(Device, name) is None:
            s.add(Device(id=name, hostname=name.upper(), type="server", token_hash=f"h-{name}",
                         revoked=False))
    s.commit()
    # the shared test database survives between runs: start from a clean slate for these two
    s.query(MetricSample).filter(MetricSample.device_id.in_(["pdf-a", "pdf-b"])).delete(
        synchronize_session=False)
    s.commit()
    for name, base in (("pdf-a", 20.0), ("pdf-b", 60.0)):
        for i in range(336):                       # every 30 min for 7 days
            ts = start + timedelta(minutes=30 * i)
            cpu = round(base + (i % 7) * 1.5, 2)   # deterministic, not random
            ram = round(base * 2 + (i % 5), 2)
            disk = round(40.0 + (i % 3), 2)
            seeded[name].append((cpu, ram, disk))
            s.add(MetricSample(device_id=name, ts=ts, received_at=ts, cpu=cpu, ram=ram,
                               disk=disk, net_rx=1.0, net_tx=2.0))
    s.commit()

    data = collect_report_data(s, ["pdf-a", "pdf-b"], start, end, include_file_events=False)
    s.close()

    rows = {r["device"]: r for r in data["per_device"]}
    for name, values in seeded.items():
        row = rows[name.upper()]
        cpus = [v[0] for v in values]
        rams = [v[1] for v in values]
        disks = [v[2] for v in values]
        assert row["samples"] == len(values)
        assert row["cpu_avg"] == round(sum(cpus) / len(cpus), 1)
        assert row["cpu_max"] == round(max(cpus), 1)
        assert row["ram_avg"] == round(sum(rams) / len(rams), 1)
        assert row["ram_max"] == round(max(rams), 1)
        assert row["disk_max"] == round(max(disks), 1)

    # every chart point must be the mean of the samples that fall in its bucket
    span_s = (end - start).total_seconds()
    bucket_s = max(3600.0, span_s / 48)
    expected: dict[int, list[tuple[float, float]]] = {}
    for name, values in seeded.items():
        for i, (cpu, ram, _disk) in enumerate(values):
            ts = start + timedelta(minutes=30 * i)
            b = int((ts - start).total_seconds() // bucket_s)
            expected.setdefault(b, []).append((cpu, ram))
    assert len(data["chart"]) == len(expected)
    for (t, cpu, ram), b in zip(data["chart"], sorted(expected)):
        pts = expected[b]
        assert cpu == round(sum(p[0] for p in pts) / len(pts), 1)
        assert ram == round(sum(p[1] for p in pts) / len(pts), 1)
        assert start <= t <= end
