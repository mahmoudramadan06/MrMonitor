from server.alerts import deliver as d


def test_retries_transient_failure_then_succeeds():
    calls = []
    def flaky(*a):
        calls.append(1); return "sent" if len(calls) == 3 else "failed:TimeoutError"
    slept = []
    assert d._with_retry(flaky, "x", sleep=slept.append) == "sent"
    assert len(calls) == 3 and slept == [5, 20]


def test_skipped_and_sent_are_final_and_failure_reports_last_error():
    n = []
    assert d._with_retry(lambda *a: n.append(1) or "skipped:not_configured", sleep=lambda s: None) == "skipped:not_configured"
    assert len(n) == 1
    assert d._with_retry(lambda *a: "failed:http_500", sleep=lambda s: None) == "failed:http_500"


def test_dead_email_does_not_block_telegram(monkeypatch):
    monkeypatch.setattr(d, "send_email", lambda *a: "failed:SMTPException")
    monkeypatch.setattr(d, "send_telegram", lambda *a: "sent")
    out = d.deliver("h", "cpu_high", "warning", "m", "t", sleep=lambda s: None)
    assert out == {"email": "failed:SMTPException", "telegram": "sent"}
