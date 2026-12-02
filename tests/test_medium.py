"""Medium-tier collector: honest states, failures never escape the loop."""
from __future__ import annotations

from agent.adapters.base import CollectorResult
from agent.collectors.medium import MediumCollector


class FakeAdapter:
    def services(self):
        return CollectorResult(status="ok", data={"services": [{"name": "sshd", "state": "running"}]}, reason=None)

    def process_list(self):
        return CollectorResult(status="ok", data={"processes": [{"pid": 1, "name": "init"}]}, reason=None)

    def listening_ports(self):
        return CollectorResult(status="ok", data={"ports": [{"port": 22, "address": "0.0.0.0", "pid": 1}]}, reason=None)


class BrokenAdapter(FakeAdapter):
    def services(self):
        raise RuntimeError("boom")

    def listening_ports(self):
        return CollectorResult(status="unsupported", data=None, reason="pywin32_not_installed")


def test_medium_collects_three_tiers():
    out = MediumCollector(FakeAdapter()).collect()
    assert out["services"]["status"] == "ok"
    assert out["processes"]["data"]["processes"][0]["pid"] == 1
    assert out["ports"]["data"]["ports"][0]["port"] == 22
    assert "_meta_medium" in out


def test_broken_collector_is_error_not_exception():
    c = MediumCollector(BrokenAdapter())
    out = c.collect()
    assert out["services"]["status"] == "error"
    assert "boom" in (out["services"]["reason"] or "")
    assert out["ports"]["status"] == "unsupported"   # passed through honestly
    assert out["processes"]["status"] == "ok"        # others unaffected
    assert c.errors["services"] == "boom"
