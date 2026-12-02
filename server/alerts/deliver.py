"""Alert delivery channels: SMTP email + Telegram. Both optional.

Honesty contract: a channel that is not configured reports "skipped", a channel
that fails reports the failure and is audited - delivery problems never crash
the alert engine and are never silently swallowed.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

import httpx

from .. import config

log = logging.getLogger("mrm.alerts.deliver")


def format_alert(hostname: str, rule: str, severity: str, message: str, opened_at: str) -> str:
    return f"[MrMonitor] {severity.upper()} {rule} on {hostname}: {message} ({opened_at} UTC)"


def send_email(subject: str, body: str) -> str:
    if not (config.SMTP_HOST and config.ALERT_EMAIL_TO):
        return "skipped:not_configured"
    msg = EmailMessage()
    msg["From"] = config.SMTP_FROM
    msg["To"] = ", ".join(config.ALERT_EMAIL_TO)
    msg["Subject"] = subject
    msg.set_content(body)
    import html as _html
    msg.add_alternative(   # spec §8: plain text plus HTML; every value is escaped
        "<html><body style=\"font-family:sans-serif\"><h3>" + _html.escape(subject) + "</h3><p>"
        + _html.escape(body).replace("\n", "<br>") + "</p></body></html>", subtype="html")
    try:
        # Always verify the server certificate (a bare starttls() would not).
        ctx = ssl.create_default_context(cafile=config.SMTP_CA_FILE or None)
        if config.SMTP_PORT == 465:                  # SMTPS: TLS from the first byte
            smtp_cm = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=15, context=ctx)
        else:                                        # 587 and others: STARTTLS
            smtp_cm = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
        with smtp_cm as smtp:
            smtp.ehlo()
            if config.SMTP_PORT != 465:
                smtp.starttls(context=ctx)
            if config.SMTP_USER:
                smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
            smtp.send_message(msg)
        log.info("alert email sent to %s", config.ALERT_EMAIL_TO)
        return "sent"
    except Exception as exc:  # noqa: BLE001
        log.error("alert email failed: %s", exc)
        return f"failed:{type(exc).__name__}"


def send_telegram(text: str) -> str:
    if not (config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID):
        return "skipped:not_configured"
    url = f"{config.TELEGRAM_API_BASE}/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        r = httpx.post(url, json={"chat_id": config.TELEGRAM_CHAT_ID, "text": text}, timeout=15)
        if r.status_code == 200 and r.json().get("ok"):
            log.info("alert telegram sent")
            return "sent"
        log.error("alert telegram failed: %s %s", r.status_code,
                  r.text[:200].replace(config.TELEGRAM_BOT_TOKEN, "<token>"))
        return f"failed:http_{r.status_code}"
    except Exception as exc:  # noqa: BLE001
        log.error("alert telegram failed: %s", str(exc).replace(config.TELEGRAM_BOT_TOKEN, "<token>"))
        return f"failed:{type(exc).__name__}"


RETRY_DELAYS_S = (0, 5, 20)  # attempt now, again after 5 s, again after 20 s


def _with_retry(send, *args, sleep=None, delays=None) -> str:
    """Retry transient failures only. 'skipped' (not configured) is final, 'sent' is final."""
    import time as _time
    sleep = sleep or _time.sleep
    outcome = "failed:no_attempt"
    for i, delay in enumerate(delays if delays is not None else RETRY_DELAYS_S):
        if delay:
            sleep(delay)
        outcome = send(*args)
        if not outcome.startswith("failed"):
            break
        log.warning("delivery attempt %d failed: %s", i + 1, outcome)
    return outcome


def deliver(hostname: str, rule: str, severity: str, message: str, opened_at: str,
            sleep=None, delays=None) -> dict[str, str]:
    """Send on every configured channel. Each channel retries independently; a dead channel
    never blocks the other, and the final outcome per channel is returned for the audit trail."""
    text = format_alert(hostname, rule, severity, message, opened_at)
    return {"email": _with_retry(send_email, text, text, sleep=sleep, delays=delays),
            "telegram": _with_retry(send_telegram, text, sleep=sleep, delays=delays)}
