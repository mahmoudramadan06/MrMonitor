"""Background report jobs: a big fleet/period report must not tie up a request.

POST /reports/jobs returns 202 + an id at once; a small worker pool builds the PDF
and stores it under DATA_DIR/reports. Jobs left queued/running when the server
stops are marked failed on the next start (an in-process pool does not survive a
restart), never silently lost. Finished files are pruned after JOB_KEEP_DAYS.
"""
from __future__ import annotations

import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

from .config import DATA_DIR
from .db import ReportJob, SessionLocal, utcnow

log = logging.getLogger("server.report_jobs")

JOB_KEEP_DAYS = 7
REPORT_DIR = DATA_DIR / "reports"
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="report-job")


def create_job(session, owner: str, params: dict) -> ReportJob:
    job = ReportJob(id=str(uuid.uuid4()), owner=owner, params=params, status="queued")
    session.add(job)
    session.commit()
    return job


def submit(job_id: str) -> None:
    _pool.submit(run_job, job_id)


def run_job(job_id: str) -> None:
    """Build the PDF for one job. Always ends in done or failed."""
    from .reports.report_pdf import build_report_pdf, collect_report_data, resolve_window

    session = SessionLocal()
    try:
        job = session.get(ReportJob, job_id)
        if job is None:
            return
        job.status = "running"
        session.commit()
        try:
            p = job.params
            w_start, w_end, label = resolve_window(p.get("period", "1d"), p.get("start"), p.get("end"))
            devices = p.get("device_ids")
            data = collect_report_data(session, devices, w_start, w_end,
                                       include_file_events=bool(p.get("include_file_events")))
            if devices and data["devices_total"] == 0:
                raise ValueError("no enrolled device matches the selection")
            pdf = build_report_pdf(data, w_start, w_end, label)
            REPORT_DIR.mkdir(parents=True, exist_ok=True)
            name = f"{job_id}.pdf"
            (REPORT_DIR / name).write_bytes(pdf)
            job.file_name, job.size_bytes, job.status = name, len(pdf), "done"
        except Exception as exc:  # noqa: BLE001 - the failure is the job's result
            log.exception("report job %s failed", job_id)
            session.rollback()
            job = session.get(ReportJob, job_id)
            job.status, job.error = "failed", str(exc)[:500]
        job.finished_at = utcnow()
        session.commit()
    finally:
        session.close()


def mark_interrupted() -> int:
    """At startup: anything still queued/running belonged to a previous process."""
    session = SessionLocal()
    try:
        rows = session.query(ReportJob).filter(ReportJob.status.in_(("queued", "running"))).all()
        for job in rows:
            job.status, job.error, job.finished_at = "failed", "interrupted by a server restart", utcnow()
        session.commit()
        return len(rows)
    finally:
        session.close()


def prune(session) -> int:
    cutoff = utcnow() - timedelta(days=JOB_KEEP_DAYS)
    old = session.query(ReportJob).filter(ReportJob.created_at < cutoff,
                                          ReportJob.status.in_(("done", "failed"))).all()
    for job in old:
        if job.file_name:
            try:
                (REPORT_DIR / Path(job.file_name).name).unlink(missing_ok=True)
            except OSError:
                pass
        session.delete(job)
    session.commit()
    return len(old)
