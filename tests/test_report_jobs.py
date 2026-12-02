"""Async report jobs: 202 + id, background build, ownership, restart honesty."""
import time

from tests.test_rbac import TestClient, _hdr, _login, _make_user, app


def _wait(c, tok, job_id, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        j = c.get(f"/api/v1/reports/jobs/{job_id}", headers=_hdr(tok)).json()
        if j["status"] in ("done", "failed"):
            return j
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_job_runs_in_background_and_downloads_a_pdf():
    with TestClient(app) as c:
        tok = _login(c)
        r = c.post("/api/v1/reports/jobs?period=1d", headers=_hdr(tok))
        assert r.status_code == 202
        job = r.json()
        assert job["status"] in ("queued", "running", "done") and job["id"]
        done = _wait(c, tok, job["id"])
        assert done["status"] == "done", done
        d = c.get(done["download"], headers=_hdr(tok))
        assert d.status_code == 200 and d.content.startswith(b"%PDF")
        assert any(j["id"] == job["id"] for j in c.get("/api/v1/reports/jobs", headers=_hdr(tok)).json()["jobs"])


def test_bad_window_rejected_up_front_and_failed_job_reports_error():
    with TestClient(app) as c:
        tok = _login(c)
        assert c.post("/api/v1/reports/jobs?period=bogus", headers=_hdr(tok)).status_code == 422
        r = c.post("/api/v1/reports/jobs?devices=no-such-device", headers=_hdr(tok))
        assert r.status_code == 202
        done = _wait(c, tok, r.json()["id"])
        assert done["status"] == "failed" and "no enrolled device" in done["error"]
        assert c.get(f"/api/v1/reports/jobs/{done['id']}/download", headers=_hdr(tok)).status_code == 409


def test_jobs_are_private_to_their_owner_but_admin_sees_all():
    with TestClient(app) as c:
        admin = _login(c)
        _make_user(c, admin, "rj_op", "operator")
        op = _login(c, "rj_op", "Passw0rd!23456")
        mine = c.post("/api/v1/reports/jobs", headers=_hdr(op)).json()
        _wait(c, op, mine["id"])
        _make_user(c, admin, "rj_op2", "operator")
        other = _login(c, "rj_op2", "Passw0rd!23456")
        assert c.get(f"/api/v1/reports/jobs/{mine['id']}", headers=_hdr(other)).status_code == 404
        assert c.get(f"/api/v1/reports/jobs/{mine['id']}/download", headers=_hdr(other)).status_code == 404
        assert all(j["id"] != mine["id"] for j in c.get("/api/v1/reports/jobs", headers=_hdr(other)).json()["jobs"])
        assert c.get(f"/api/v1/reports/jobs/{mine['id']}", headers=_hdr(admin)).status_code == 200
        assert c.get("/api/v1/reports/jobs").status_code == 401


def test_restart_marks_unfinished_jobs_failed_and_prune_removes_old():
    from datetime import timedelta
    from server import report_jobs
    from server.db import ReportJob, SessionLocal, utcnow
    with TestClient(app):
        pass
    s = SessionLocal()
    try:
        s.add(ReportJob(id="rj-stuck", owner="x", params={}, status="running"))
        s.add(ReportJob(id="rj-old", owner="x", params={}, status="done",
                        created_at=utcnow() - timedelta(days=30)))
        s.commit()
        assert report_jobs.mark_interrupted() >= 1
        s.expire_all()
        assert s.get(ReportJob, "rj-stuck").status == "failed"
        assert "restart" in s.get(ReportJob, "rj-stuck").error
        assert report_jobs.prune(s) >= 1
        assert s.get(ReportJob, "rj-old") is None
    finally:
        s.query(ReportJob).filter(ReportJob.id.like("rj-%")).delete(synchronize_session=False)
        s.commit()
        s.close()
