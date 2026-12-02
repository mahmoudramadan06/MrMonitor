"""Shared command issuing: the dashboard endpoint and the Telegram bot both
build, sign, store and audit commands through this one path, so a command is
a command no matter which door it came in."""
from __future__ import annotations

import secrets
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from .config import COMMAND_TTL_S
from .db import Command, Device, audit, utcnow
from .security import sign_command


def issue_command(session: Session, *, device: Device, type: str, params: dict[str, Any],
                  issued_by: str, source: str, actor_type: str = "user",
                  ip: str | None = None) -> tuple[dict[str, Any], str, Command]:
    """Build + sign + store + audit a command. Returns (wire dict, signature, row).

    The caller owns delivery (hub send) and any resulting status flip to "sent".
    """
    now = utcnow()
    command = {
        "id": f"cmd_{uuid.uuid4().hex[:20]}",
        "device_id": device.id,
        "type": type,
        "params": params,
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=COMMAND_TTL_S)).isoformat().replace("+00:00", "Z"),
        "nonce": secrets.token_hex(16),
    }
    signature = sign_command(command)
    row = Command(
        id=command["id"], device_id=device.id, type=type, params=params,
        status="pending", issued_by=issued_by, source=source,
        issued_at=now, expires_at=now + timedelta(seconds=COMMAND_TTL_S),
        nonce=command["nonce"], signature=signature,
    )
    session.add(row)
    if type == "system.reboot":
        # A requested reboot is not an outage: hold offline alerting for 10 minutes.
        device.maintenance_until = now + timedelta(minutes=10)
    audit(session, actor=issued_by, actor_type=actor_type, action="command.issue",
          target=device.id,
          params={"type": type, "params": params, "command_id": command["id"]},
          ip=ip)
    session.commit()
    return command, signature, row
