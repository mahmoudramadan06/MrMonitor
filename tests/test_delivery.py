"""Delivery channel tests: format, skip-when-unconfigured, send, and honest failure."""
from __future__ import annotations

from unittest import mock

from server import config
from server.alerts import deliver


def test_format():
    text = deliver.format_alert("WS-1", "cpu_high", "warning", "CPU 95% for 5 min", "2026-12-01T00:00:00+00:00")
    assert "MrMonitor" in text and "WS-1" in text and "cpu_high" in text


def test_unconfigured_channels_are_skipped_not_failed(monkeypatch):
    monkeypatch.setattr(config, "SMTP_HOST", "")
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "")
    out = deliver.deliver("h", "r", "warning", "m", "t")
    assert out == {"email": "skipped:not_configured", "telegram": "skipped:not_configured"}


def test_email_send_calls_smtp(monkeypatch):
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(config, "ALERT_EMAIL_TO", ["ops@example.com"])
    monkeypatch.setattr(config, "SMTP_USER", "u")
    monkeypatch.setattr(config, "SMTP_PASSWORD", "p")
    with mock.patch("server.alerts.deliver.smtplib.SMTP") as smtp_cls:
        smtp = smtp_cls.return_value.__enter__.return_value
        assert deliver.send_email("s", "b") == "sent"
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("u", "p")
        smtp.send_message.assert_called_once()


def test_email_failure_is_reported_not_raised(monkeypatch):
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(config, "ALERT_EMAIL_TO", ["ops@example.com"])
    with mock.patch("server.alerts.deliver.smtplib.SMTP", side_effect=OSError("no route")):
        assert deliver.send_email("s", "b").startswith("failed:")


def test_telegram_send(monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "tok")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "123")
    with mock.patch("server.alerts.deliver.httpx.post") as post:
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"ok": True}
        assert deliver.send_telegram("hi") == "sent"
        assert post.call_args.kwargs["json"]["chat_id"] == "123"


def test_telegram_failure_is_reported_not_raised(monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "tok")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "123")
    with mock.patch("server.alerts.deliver.httpx.post", side_effect=TimeoutError()):
        assert deliver.send_telegram("hi").startswith("failed:")


def test_gmail_app_password_flow_against_mock_smtp(monkeypatch):
    """Full STARTTLS + AUTH LOGIN + delivery against a local mock SMTP server."""
    from tests.mocksmtp import MockSMTPServer, FIXTURES

    with MockSMTPServer() as srv:
        monkeypatch.setattr(config, "SMTP_HOST", "localhost")
        monkeypatch.setattr(config, "SMTP_PORT", srv.port)
        monkeypatch.setattr(config, "SMTP_USER", "mrmonitor.alerts@gmail.com")
        monkeypatch.setattr(config, "SMTP_PASSWORD", "abcd efgh ijkl mnop")  # app-password shape
        monkeypatch.setattr(config, "SMTP_FROM", "mrmonitor.alerts@gmail.com")
        monkeypatch.setattr(config, "SMTP_CA_FILE", FIXTURES + "/smtp-cert.pem")
        monkeypatch.setattr(config, "ALERT_EMAIL_TO", ["ops@example.com"])
        assert deliver.send_email("alert subject", "body text") == "sent"
        assert srv.auth == [("mrmonitor.alerts@gmail.com", "abcd efgh ijkl mnop")]
        assert len(srv.messages) == 1
        assert srv.messages[0]["to"] == ["ops@example.com"]
        assert "alert subject" in srv.messages[0]["data"]


def _cfg(monkeypatch, port, password, ca=True):
    from tests.mocksmtp import FIXTURES
    monkeypatch.setattr(config, "SMTP_HOST", "localhost")
    monkeypatch.setattr(config, "SMTP_PORT", port)
    monkeypatch.setattr(config, "SMTP_USER", "u@example.com")
    monkeypatch.setattr(config, "SMTP_PASSWORD", password)
    monkeypatch.setattr(config, "SMTP_FROM", "u@example.com")
    monkeypatch.setattr(config, "SMTP_CA_FILE", FIXTURES + "/smtp-cert.pem" if ca else "")
    monkeypatch.setattr(config, "ALERT_EMAIL_TO", ["ops@example.com"])


def test_smtp_wrong_password_is_failed_not_sent(monkeypatch):
    from tests.mocksmtp import MockSMTPServer

    with MockSMTPServer(password="right") as srv:
        _cfg(monkeypatch, srv.port, "wrong")
        assert deliver.send_email("s", "b") == "failed:SMTPAuthenticationError"
        assert srv.messages == []


def test_smtp_untrusted_certificate_is_refused(monkeypatch):
    from tests.mocksmtp import MockSMTPServer

    with MockSMTPServer(password="right") as srv:
        _cfg(monkeypatch, srv.port, "right", ca=False)
        out = deliver.send_email("s", "b")
        assert out.startswith("failed:") and srv.messages == []


def test_smtp_connection_refused_is_failed(monkeypatch):
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    _cfg(monkeypatch, port, "x")
    assert deliver.send_email("s", "b").startswith("failed:")


class _FakeTelegram:
    """Local HTTP server that mimics api.telegram.org/bot<TOKEN>/sendMessage."""

    def __init__(self, status=200, body=b'{"ok": true}', delay=0.0):
        import http.server, threading, time
        outer = self
        self.requests = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                outer.requests.append((self.path, self.rfile.read(n)))
                time.sleep(delay)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def _tg(monkeypatch, fake):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:SECRETTOKEN")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    monkeypatch.setattr(config, "TELEGRAM_API_BASE", fake.base)


def test_telegram_real_http_success(monkeypatch):
    fake = _FakeTelegram()
    try:
        _tg(monkeypatch, fake)
        assert deliver.send_telegram("hello") == "sent"
        path, body = fake.requests[0]
        assert path == "/bot123:SECRETTOKEN/sendMessage"
        assert b'"chat_id": "42"' in body or b'"chat_id":"42"' in body
    finally:
        fake.close()


def test_telegram_error_statuses_are_failed(monkeypatch):
    for status in (401, 400, 429, 500):
        fake = _FakeTelegram(status=status, body=b'{"ok": false, "description": "nope"}')
        try:
            _tg(monkeypatch, fake)
            assert deliver.send_telegram("x") == f"failed:http_{status}"
        finally:
            fake.close()


def test_telegram_200_but_not_ok_is_failed(monkeypatch):
    for body in (b'{"ok": false}', b"<html>proxy</html>"):
        fake = _FakeTelegram(body=body)
        try:
            _tg(monkeypatch, fake)
            assert deliver.send_telegram("x").startswith("failed:")
        finally:
            fake.close()


def test_telegram_unreachable_is_failed_and_token_not_logged(monkeypatch, caplog):
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:SECRETTOKEN")
    monkeypatch.setattr(config, "TELEGRAM_CHAT_ID", "42")
    monkeypatch.setattr(config, "TELEGRAM_API_BASE", f"http://127.0.0.1:{port}")
    assert deliver.send_telegram("x").startswith("failed:")
    assert "SECRETTOKEN" not in caplog.text


def test_smtps_port_465_implicit_tls(monkeypatch):
    """Spec §8: SMTP over SSL (465) as well as STARTTLS (587)."""
    from tests.mocksmtp import MockSMTPServer

    with MockSMTPServer(password="right", implicit_tls=True) as srv:
        _cfg(monkeypatch, srv.port, "right")
        monkeypatch.setattr(config, "SMTP_PORT", 465)          # the code switches on the port number
        # the mock listens on a random port, so route the 465 connection to it
        real_ssl = __import__("smtplib").SMTP_SSL

        class _Redirect(real_ssl):
            def __init__(self, host, port, **kw):
                super().__init__(host, srv.port, **kw)

        monkeypatch.setattr("server.alerts.deliver.smtplib.SMTP_SSL", _Redirect)
        assert deliver.send_email("tls465", "body") == "sent"
        assert srv.auth == [("u@example.com", "right")]
        assert srv.messages and "tls465" in srv.messages[0]["data"]


def test_email_has_plain_and_escaped_html_parts(monkeypatch):
    from tests.mocksmtp import MockSMTPServer

    with MockSMTPServer(password="right") as srv:
        _cfg(monkeypatch, srv.port, "right")
        assert deliver.send_email("disk <b>low</b>", "C: 3% free\n<script>x</script>") == "sent"
        data = srv.messages[0]["data"]
        assert "multipart/alternative" in data and "text/plain" in data and "text/html" in data
        assert "<script>" not in data.split("text/html", 1)[1]        # HTML part is escaped
        assert "&lt;script&gt;" in data
