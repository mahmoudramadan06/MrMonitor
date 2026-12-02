"""Agent-facing endpoints: enrollment and HTTP fallback ingest."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..config import IDLE_FAST_S
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..config import DEFAULT_GROUP, MAX_INGEST_BATCH
from ..db import Device, EnrollmentCode, SessionLocal, audit, get_session, utcnow
from ..security import new_token, public_key_b64, sha256_hex

log = logging.getLogger("sme.api.agents")
router = APIRouter(prefix="/api/v1/agent", tags=["agent"])


class EnrollRequest(BaseModel):
    code: str = Field(min_length=8, max_length=64)
    hw_fingerprint: str | None = None
    hostname: str = Field(default="unknown", max_length=255)
    os: str | None = None
    os_version: str | None = None
    arch: str | None = None
    agent_version: str | None = None


_enroll_failures: dict[str, list[float]] = {}
ENROLL_WINDOW_S = 60.0
ENROLL_MAX_FAILURES = 10


def _enroll_limited(ip: str) -> bool:
    """Per-IP limit on bad enrollment codes: 10 in a minute. In memory, a restart clears it."""
    import time
    now = time.time()
    if len(_enroll_failures) > 5000:
        _enroll_failures.clear()
    fails = [t for t in _enroll_failures.get(ip, []) if now - t < ENROLL_WINDOW_S]
    _enroll_failures[ip] = fails
    return len(fails) >= ENROLL_MAX_FAILURES


def _enroll_fail(ip: str) -> None:
    import time
    _enroll_failures.setdefault(ip, []).append(time.time())


@router.post("/enroll", status_code=201)
def enroll(payload: EnrollRequest, request: Request, session: Session = Depends(get_session)) -> dict[str, Any]:
    ip = request.client.host if request.client else "?"
    if _enroll_limited(ip):
        raise HTTPException(status_code=429, detail="too_many_attempts")   # no audit row: a flood must not fill the log
    code_hash = sha256_hex(payload.code.strip().upper())
    row = session.scalar(select(EnrollmentCode).where(EnrollmentCode.code_hash == code_hash))
    now = utcnow()
    if row is None:
        _enroll_fail(ip)
        audit(session, actor="unknown", actor_type="agent", action="enroll",
              target=payload.hostname, params={"code": "redacted"}, result="invalid_code",
              ip=request.client.host if request.client else None)
        session.commit()
        raise HTTPException(status_code=403, detail="invalid_code")
    if row.used_at is not None:
        _enroll_fail(ip)
        raise HTTPException(status_code=403, detail="code_already_used")
    expires_at = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    if expires_at < now:
        _enroll_fail(ip)
        raise HTTPException(status_code=403, detail="code_expired")

    device_id = str(uuid.uuid4())
    # Atomic claim: only one concurrent request can flip used_at from NULL.
    claimed = session.execute(
        update(EnrollmentCode)
        .where(EnrollmentCode.id == row.id, EnrollmentCode.used_at.is_(None))
        .values(used_at=now, used_by_device=device_id)
    )
    if claimed.rowcount != 1:
        session.rollback()
        raise HTTPException(status_code=403, detail="code_already_used")
    token = new_token(32)
    device = Device(
        id=device_id,
        hostname=payload.hostname or "unknown",
        display_name=payload.hostname,
        type=row.device_type,
        group_name=row.group_name or DEFAULT_GROUP,
        os=payload.os,
        os_version=payload.os_version,
        arch=payload.arch,
        agent_version=payload.agent_version,
        hw_fingerprint=payload.hw_fingerprint,
        ip_address=request.client.host if request.client else None,
        token_hash=sha256_hex(token),
        first_seen=now,
        status="unknown",
        status_since=now,
    )
    session.add(device)
    row.used_at = now
    row.used_by_device = device_id
    audit(session, actor="agent", actor_type="agent", action="enroll", target=device_id,
          params={"hostname": payload.hostname, "group": row.group_name},
          ip=request.client.host if request.client else None)
    session.commit()
    log.info("device enrolled: %s (%s)", payload.hostname, device_id)
    return {
        "device_id": device_id,
        "device_token": token,
        "server_time": now.isoformat(),
        "server_public_key": public_key_b64(),
        "protocol_version": 1,
        "config": {"fast_interval_s": IDLE_FAST_S, "medium_interval_s": 60},
    }


class IngestBatch(BaseModel):
    messages: list[dict[str, Any]] = Field(default_factory=list)


@router.post("/ingest")
async def ingest_batch(
    batch: IngestBatch,
    request: Request,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    from ..main import get_pipeline  # late import to avoid a cycle

    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing_token")
    token = authorization.split(" ", 1)[1].strip()
    device = session.scalar(select(Device).where(Device.token_hash == sha256_hex(token)))
    if device is None or device.revoked:
        raise HTTPException(status_code=401, detail="invalid_token")
    if len(batch.messages) > MAX_INGEST_BATCH:
        raise HTTPException(status_code=413, detail="batch_too_large")

    pipeline = get_pipeline()
    accepted = duplicates = rejected = 0
    for env in batch.messages:
        try:
            outcome = await pipeline.handle(device, env)
            if outcome == "duplicate":
                duplicates += 1
            else:
                accepted += 1
        except Exception:
            rejected += 1
    device.last_seen = utcnow()
    session.commit()
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected, "retry_after": None}
