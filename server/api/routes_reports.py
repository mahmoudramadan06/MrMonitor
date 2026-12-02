"""Report downloads (PDF). Auth required; downloads are audited with their params."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

from .. import report_jobs
from ..db import ReportJob, audit, get_session
from ..reports.report_pdf import PERIOD_PRESETS, build_report_pdf, collect_report_data, resolve_window
from ..reports.shift_pdf import shift_window
from ..scheduler.shift import ShiftSchedule
from .deps import get_current_user

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


def _parse_devices(devices: str) -> list[str] | None:
    devices = (devices or "all").strip()
    if devices in ("", "all"):
        return None
    return [d.strip() for d in devices.split(",") if d.strip()]


@router.get("/fleet.pdf")
def fleet_pdf(request: Request,
              devices: str = Query(default="all"),
              period: str = Query(default="1d"),
              start: str | None = Query(default=None),
              end: str | None = Query(default=None),
              claims: dict = Depends(get_current_user),
              session: Session = Depends(get_session)) -> Response:
    try:
        w_start, w_end, label = resolve_window(period, start, end)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    device_ids = _parse_devices(devices)
    data = collect_report_data(session, device_ids, w_start, w_end,
                               include_file_events=bool(claims.get("flags", {}).get("can_view_file_events")))
    if device_ids and data["devices_total"] == 0:
        raise HTTPException(status_code=404, detail="no enrolled device matches the selection")
    pdf = build_report_pdf(data, w_start, w_end, label)
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="report_download",
          target="fleet.pdf",
          params={"devices": devices, "period": period, "start": start, "end": end},
          result="ok", ip=request.client.host if request.client else None)
    session.commit()
    name = f"mrmonitor-report-{w_end.date().isoformat()}.pdf"
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/shift.pdf")
def shift_pdf(request: Request, claims: dict = Depends(get_current_user),
              session: Session = Depends(get_session)) -> Response:
    from ..scheduler.schedule import load_schedule
    schedule = load_schedule(session)          # the configured global schedule, not the built-in default
    start, end = shift_window(schedule)
    data = collect_report_data(session, None, start, end,
                               include_file_events=bool(claims.get("flags", {}).get("can_view_file_events")))
    label = f"shift {start.date().isoformat()} ({start.strftime('%H:%M')}-{end.strftime('%H:%M')} UTC)"
    pdf = build_report_pdf(data, start, end, label, tz_name=schedule.timezone)
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="report_download",
          target="shift.pdf", params={"start": start.isoformat(), "end": end.isoformat()},
          result="ok", ip=request.client.host if request.client else None)
    session.commit()
    name = f"shift-report-{end.date().isoformat()}.pdf"
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _job_view(job: ReportJob) -> dict:
    return {"id": job.id, "status": job.status, "error": job.error, "params": job.params,
            "created_at": job.created_at.isoformat(),
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "size_bytes": job.size_bytes,
            "download": f"/api/v1/reports/jobs/{job.id}/download" if job.status == "done" else None}


def _own_job(session: Session, job_id: str, claims: dict) -> ReportJob:
    job = session.get(ReportJob, job_id)
    # someone else's job looks the same as a missing one unless the caller is an admin
    if job is None or (job.owner != claims.get("sub") and claims.get("role") != "admin"):
        raise HTTPException(status_code=404, detail="report job not found")
    return job


@router.post("/jobs", status_code=202)
def create_report_job(request: Request,
                      devices: str = Query(default="all"),
                      period: str = Query(default="1d"),
                      start: str | None = Query(default=None),
                      end: str | None = Query(default=None),
                      claims: dict = Depends(get_current_user),
                      session: Session = Depends(get_session)) -> dict:
    try:
        resolve_window(period, start, end)          # reject a bad window now, not in the worker
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    report_jobs.prune(session)
    params = {"device_ids": _parse_devices(devices), "period": period, "start": start, "end": end,
              "include_file_events": bool(claims.get("flags", {}).get("can_view_file_events"))}
    job = report_jobs.create_job(session, claims.get("sub", "?"), params)
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="report_job_created",
          target=job.id, params={"devices": devices, "period": period, "start": start, "end": end},
          result="ok", ip=request.client.host if request.client else None)
    session.commit()
    report_jobs.submit(job.id)
    return _job_view(job)


@router.get("/jobs")
def list_report_jobs(claims: dict = Depends(get_current_user),
                     session: Session = Depends(get_session)) -> dict:
    q = session.query(ReportJob)
    if claims.get("role") != "admin":
        q = q.filter(ReportJob.owner == claims.get("sub"))
    return {"jobs": [_job_view(j) for j in q.order_by(ReportJob.created_at.desc()).limit(50)]}


@router.get("/jobs/{job_id}")
def get_report_job(job_id: str, claims: dict = Depends(get_current_user),
                   session: Session = Depends(get_session)) -> dict:
    return _job_view(_own_job(session, job_id, claims))


@router.get("/jobs/{job_id}/download")
def download_report_job(job_id: str, request: Request, claims: dict = Depends(get_current_user),
                        session: Session = Depends(get_session)) -> FileResponse:
    job = _own_job(session, job_id, claims)
    if job.status != "done" or not job.file_name:
        raise HTTPException(status_code=409, detail=f"report is {job.status}")
    path = report_jobs.REPORT_DIR / job.file_name
    if not path.exists():
        raise HTTPException(status_code=410, detail="report file is gone")
    audit(session, actor=claims.get("sub", "?"), actor_type="user", action="report_download",
          target=f"job:{job.id}", params=job.params, result="ok",
          ip=request.client.host if request.client else None)
    session.commit()
    return FileResponse(path, media_type="application/pdf", filename=f"mrmonitor-report-{job.id[:8]}.pdf")
