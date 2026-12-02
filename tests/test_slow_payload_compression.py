"""Slow-payload compression: full data on change/new session, compact marker otherwise."""
import json

from agent.core.client import AgentClient


def _bare_client():
    c = AgentClient.__new__(AgentClient)          # no wiring needed for payload shaping
    c._last_sent_hash = {}
    return c


def _col(data_marker):
    return {"status": "ok", "collected_at": "2026-12-01T00:00:00+00:00",
            "data": {"software": [{"name": data_marker}], "software_count": 1}}


def test_full_then_marker_then_full_on_change():
    c = _bare_client()
    m1 = {"inventory": _col("A"), "updates": {"status": "error", "reason": "boom"}}
    c._compress_slow_payloads(m1)
    assert m1["inventory"].get("hash") and m1["inventory"]["data"]      # first send: full
    assert m1["updates"]["status"] == "error" and "hash" not in m1["updates"]  # errors pass through
    sent_hash = m1["inventory"]["hash"]

    m2 = {"inventory": _col("A")}
    c._compress_slow_payloads(m2)
    assert m2["inventory"] == {"status": "ok", "unchanged": True, "hash": sent_hash,
                               "collected_at": "2026-12-01T00:00:00+00:00"}    # same data: marker

    m3 = {"inventory": _col("B")}
    c._compress_slow_payloads(m3)
    assert m3["inventory"]["data"] and m3["inventory"]["hash"] != sent_hash    # changed: full again

    c._last_sent_hash.clear()                                           # new session
    m4 = {"inventory": _col("B")}
    c._compress_slow_payloads(m4)
    assert m4["inventory"]["data"]                                      # full again after reconnect


def test_marker_and_full_payloads_stay_json_small_and_serializable():
    c = _bare_client()
    m = {"updates": {"status": "ok", "collected_at": "t",
                     "data": {"updates": [{"title": "x"}], "pending_count": 1}}}
    c._compress_slow_payloads(m)
    json.dumps(m)                                                        # must serialize for the ws frame
    c._compress_slow_payloads(m)
    marker = m["updates"]
    assert marker["unchanged"] is True and len(json.dumps(marker)) < 200
