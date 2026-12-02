"""Secrets must not reach log output (spec §12.7)."""
from __future__ import annotations

import logging

import tests.test_rbac  # noqa: F401  (sets the throwaway DB before server.config binds)


def test_redactor_strips_token_and_password_and_httpx_url_logging_is_off(monkeypatch):
    from server import config
    from server.main import _SecretRedactor
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123456:ABCdefSECRETtoken")
    monkeypatch.setattr(config, "SMTP_PASSWORD", "hunter2-smtp-pw")
    f = _SecretRedactor()
    rec = logging.LogRecord("x", logging.INFO, __file__, 1,
                            "POST https://api.telegram.org/bot%s/getUpdates pw=%s", 
                            ("123456:ABCdefSECRETtoken", "hunter2-smtp-pw"), None)
    assert f.filter(rec) is True
    out = rec.getMessage()
    assert "SECRETtoken" not in out and "hunter2" not in out and out.count("<redacted>") == 2
    clean = logging.LogRecord("x", logging.INFO, __file__, 1, "nothing secret %s", ("here",), None)
    f.filter(clean)
    assert clean.getMessage() == "nothing secret here"
    assert logging.getLogger("httpx").level >= logging.WARNING      # URL (with token) is not logged at INFO
