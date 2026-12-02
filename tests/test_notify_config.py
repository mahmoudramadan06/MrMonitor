"""Notification settings: encrypted at rest, masked in API, never audited, RBAC, validation."""
from tests.test_rbac import TestClient, app, _login, _hdr, _make_user


import pytest


@pytest.fixture(autouse=True)
def _restore_config():
    from server import config
    keep = {k: getattr(config, k) for k in ('SMTP_HOST','SMTP_PORT','SMTP_USER','SMTP_PASSWORD','SMTP_FROM','ALERT_EMAIL_TO','TELEGRAM_BOT_TOKEN','TELEGRAM_CHAT_ID')}
    yield
    from server.db import SessionLocal, Setting
    s = SessionLocal()
    try:
        row = s.get(Setting, 'notify.config')
        if row is not None:
            s.delete(row); s.commit()
    finally:
        s.close()
    for k, v in keep.items():
        setattr(config, k, v)


def test_secrets_encrypted_masked_and_gated():
    from server.db import SessionLocal, Setting, AuditLog
    from sqlalchemy import select
    secret_pw, secret_tok = "S3cretAppPassw0rd", "123456:ABC-secretbottoken"
    with TestClient(app) as c:
        admin = _login(c)
        _make_user(c, admin, "nview", "viewer")
        view = _login(c, "nview", "Passw0rd!23456")
        r = c.put("/api/v1/settings/notifications", headers=_hdr(admin), json={
            "smtp_host": "smtp.gmail.com", "smtp_port": 587, "smtp_user": "me@gmail.com",
            "smtp_password": secret_pw, "alert_email_to": "a@x.com, b@y.org",
            "telegram_bot_token": secret_tok, "telegram_chat_id": "42"})
        assert r.status_code == 200, r.text
        body = c.get("/api/v1/settings/notifications", headers=_hdr(admin)).text
        assert secret_pw not in body and secret_tok not in body
        assert '"smtp_password":"set"' in body.replace(" ", "")
        s = SessionLocal()
        try:
            raw = s.get(Setting, "notify.config").value
            audits = " ".join(str(a.params) for a in s.scalars(select(AuditLog)).all())
        finally:
            s.close()
        assert secret_pw not in raw and secret_tok not in raw          # encrypted at rest
        assert secret_pw not in audits and secret_tok not in audits    # never audited
        # empty secret keeps the stored one
        c.put("/api/v1/settings/notifications", headers=_hdr(admin), json={"smtp_password": ""})
        assert '"smtp_password":"set"' in c.get("/api/v1/settings/notifications", headers=_hdr(admin)).text.replace(" ", "")
        # viewer denied
        assert c.get("/api/v1/settings/notifications", headers=_hdr(view)).status_code == 403
        assert c.put("/api/v1/settings/notifications", headers=_hdr(view), json={"smtp_host": "evil"}).status_code == 403
        # validation
        for bad in ({"smtp_port": 99999}, {"alert_email_to": "not-an-email"}, {"nope": 1},
                    {"smtp_host": "a\nb"}, {"smtp_host": "x" * 500}):
            assert c.put("/api/v1/settings/notifications", headers=_hdr(admin), json=bad).status_code == 422, bad
        # unreachable SMTP is reported honestly, not crashed
        c.put("/api/v1/settings/notifications", headers=_hdr(admin), json={"smtp_host": "127.0.0.1", "smtp_port": 1})
        t = c.post("/api/v1/settings/notifications/test", headers=_hdr(admin), json={"channel": "email"})
        assert t.status_code == 200 and t.json()["result"].startswith("failed:")
        assert c.post("/api/v1/settings/notifications/test", headers=_hdr(admin), json={"channel": "sms"}).status_code == 422
        # clear
        c.put("/api/v1/settings/notifications", headers=_hdr(admin), json={"clear_smtp_password": True})
        assert '"smtp_password":"not_set"' in c.get("/api/v1/settings/notifications", headers=_hdr(admin)).text.replace(" ", "")
