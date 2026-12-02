"""Notification settings editable from the dashboard (SMTP + Telegram).

Secrets (SMTP password, Telegram bot token) are encrypted at rest with a Fernet
key kept in the data dir (0600), never returned by the API (only "set"/"not set"),
never written to the audit log, and never logged. DB values override env vars.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from . import config
from .db import Setting

_KEY_PATH = config.DATA_DIR / "keys" / "secrets.key"
SECRET_FIELDS = {"smtp_password", "telegram_bot_token"}
PLAIN_FIELDS = {"smtp_host": str, "smtp_port": int, "smtp_user": str, "smtp_from": str,
                "alert_email_to": str, "telegram_chat_id": str}
ALL_FIELDS = SECRET_FIELDS | set(PLAIN_FIELDS)
MAX_LEN = 200
_ROW = "notify.config"
_ENV_SMTP_PW = config.SMTP_PASSWORD
_ENV_TG_TOKEN = config.TELEGRAM_BOT_TOKEN
_EMAIL = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


def _fernet() -> Fernet:
    _KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not _KEY_PATH.exists():
        _KEY_PATH.write_bytes(Fernet.generate_key())
        os.chmod(_KEY_PATH, 0o600)
    return Fernet(_KEY_PATH.read_bytes())


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        return ""  # key lost/rotated: treated as not set, never crashes alerting


def _load(session: Session) -> dict[str, Any]:
    row = session.get(Setting, _ROW)
    if row is None:
        return {}
    try:
        data = json.loads(row.value)
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def validate(updates: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, value in updates.items():
        if key not in ALL_FIELDS:
            raise KeyError(key)
        if value is None:
            continue
        if key == "smtp_port":
            port = int(value)
            if not 1 <= port <= 65535:
                raise ValueError(key)
            clean[key] = port
            continue
        if not isinstance(value, str) or len(value) > MAX_LEN or re.search(r"[\x00-\x1f]", value):
            raise ValueError(key)
        value = value.strip()
        if key == "alert_email_to" and value:
            for addr in value.split(","):
                if not _EMAIL.match(addr.strip()):
                    raise ValueError(key)
        if key == "smtp_from" and value and not _EMAIL.match(value) and "<" not in value:
            raise ValueError(key)
        clean[key] = value
    return clean


def save(session: Session, updates: dict[str, Any]) -> list[str]:
    """Merge updates. An empty secret means 'keep the current one'; use clear_* to remove."""
    clean = validate({k: v for k, v in updates.items() if not k.startswith("clear_")})
    stored = _load(session)
    changed: list[str] = []
    for key, value in clean.items():
        if key in SECRET_FIELDS:
            if value == "":
                continue
            stored[key] = encrypt(value)
        else:
            stored[key] = value
        changed.append(key)
    for key in SECRET_FIELDS:
        if updates.get("clear_" + key) is True:
            stored.pop(key, None)
            changed.append(key + ":cleared")
    blob = json.dumps(stored)
    row = session.get(Setting, _ROW)
    if row is None:
        session.add(Setting(key=_ROW, value=blob))
    else:
        row.value = blob
    session.flush()
    apply(session)
    return changed


def apply(session: Session) -> None:
    """Push DB values into the live config module used by the senders."""
    stored = _load(session)
    if "smtp_host" in stored:
        config.SMTP_HOST = stored["smtp_host"]
    if "smtp_port" in stored:
        config.SMTP_PORT = int(stored["smtp_port"])
    if "smtp_user" in stored:
        config.SMTP_USER = stored["smtp_user"]
    if "smtp_from" in stored:
        config.SMTP_FROM = stored["smtp_from"] or config.SMTP_USER or "mrmonitor@localhost"
    if "alert_email_to" in stored:
        config.ALERT_EMAIL_TO = [x.strip() for x in stored["alert_email_to"].split(",") if x.strip()]
    if "telegram_chat_id" in stored:
        config.TELEGRAM_CHAT_ID = stored["telegram_chat_id"]
    # secrets fall back to the env value when cleared from the DB
    config.SMTP_PASSWORD = decrypt(stored["smtp_password"]) if "smtp_password" in stored else _ENV_SMTP_PW
    config.TELEGRAM_BOT_TOKEN = (decrypt(stored["telegram_bot_token"]) if "telegram_bot_token" in stored
                                 else _ENV_TG_TOKEN)


def masked_view() -> dict[str, Any]:
    """Effective config for the UI. Secrets are only reported as set / not set."""
    return {
        "smtp_host": config.SMTP_HOST, "smtp_port": config.SMTP_PORT, "smtp_user": config.SMTP_USER,
        "smtp_from": config.SMTP_FROM, "alert_email_to": ",".join(config.ALERT_EMAIL_TO),
        "telegram_chat_id": config.TELEGRAM_CHAT_ID,
        "smtp_password": "set" if config.SMTP_PASSWORD else "not_set",
        "telegram_bot_token": "set" if config.TELEGRAM_BOT_TOKEN else "not_set",
    }
