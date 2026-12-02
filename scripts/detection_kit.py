#!/usr/bin/env python3
"""Detection test kit (proposal P11). One command, one table: for each detector it feeds a real attack-like
input and a normal input, and checks the alert opens for the first and NOT for the second.

    python3 scripts/detection_kit.py            # exit 0 only if every case behaves

Scope, honestly: it exercises the agent collectors on THIS machine's file system and the server rules in
a throwaway database. It does not prove Windows collectors, real networks or real malware."""
from __future__ import annotations

import asyncio
import os
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_tmp = tempfile.mkdtemp(prefix="mrm-kit-")
os.environ["MRM_DATA_DIR"] = _tmp
os.environ["MRM_DB_URL"] = f"sqlite:///{_tmp}/kit.db"

from fastapi.testclient import TestClient  # noqa: E402

from agent.collectors.canary import CanaryWatch  # noqa: E402
from server import neighbors as nb  # noqa: E402
from server.alerts import anomaly  # noqa: E402
from server.alerts.engine import AlertEngine  # noqa: E402
from server.db import Alert, NetworkNeighbor, SessionLocal, init_db  # noqa: E402
from server.main import app  # noqa: E402
from server.realtime.hub import DashboardHub  # noqa: E402

RESULTS: list[tuple[str, str, bool]] = []


def case(detector: str, name: str, ok: bool) -> None:
    RESULTS.append((detector, name, bool(ok)))


def dev(i: str):
    return SimpleNamespace(id=i, hostname=i, display_name=None, type="user", ip_address=None, overtime_until=None)


def rules_for(s, device_id: str) -> set[str]:
    s.expire_all()
    return {a.rule for a in s.query(Alert).filter(Alert.device_id == device_id, Alert.state != "resolved").all()}


def run() -> None:
    init_db()
    eng = AlertEngine(DashboardHub())
    s = SessionLocal()
    now = datetime.now(timezone.utc)

    # 1. Ransomware canary + change rate: real files, real agent collector, then the server rule.
    d = Path(tempfile.mkdtemp(prefix="kit-docs-"))
    for i in range(40):
        (d / f"f{i}.txt").write_text("x" * (i + 1))
    w = CanaryWatch([str(d)], str(d.parent / "kit-canary.json"), rate=20)
    w.poll()
    quiet = w.poll()
    case("ransomware", "normal idle folder gives no event", quiet == [])
    for i in range(3):
        (d / f"f{i}.txt").write_text("edited")
    case("ransomware", "3 normal edits give no event", w.poll() == [])
    for i in range(30):
        (d / f"f{i}.txt").write_text("ENCRYPTED!" * 3)
    c = next(Path(w._canaries[str(d)]["path"]).parent.glob(".mrm-canary-*"))
    Path(w._canaries[str(d)]["path"]).write_bytes(b"locked")
    ev = w.poll()
    kinds = {e["event_type"] for e in ev}
    case("ransomware", "mass encryption reports canary_tripped and mass_file_change",
         kinds == {"canary_tripped", "mass_file_change"})
    for e in ev:
        asyncio.run(eng.evaluate_event(dev("kit-r"), e))
    r = rules_for(s, "kit-r")
    case("ransomware", "server opens both critical alerts", r == {"ransomware_canary_tripped", "ransomware_mass_file_change"})
    asyncio.run(eng.evaluate_event(dev("kit-r2"), {"event_type": "file_modified", "data": {"path": "/x"}}))
    case("ransomware", "an ordinary file event opens no ransomware alert",
         not any(x.startswith("ransomware") for x in rules_for(s, "kit-r2")))

    # 2. Unknown device (passive ARP): learning window, then a stranger seen twice.
    s.query(NetworkNeighbor).delete()
    s.commit()
    nets = nb.parse_nets("192.168.7.0/24")
    t0 = now - timedelta(hours=40)
    router = {"neighbors": [{"ip": "192.168.7.1", "mac": "aa:00:00:00:00:01"}], "self_macs": ["aa:00:00:00:00:99"]}
    for k in range(3):
        nb.process(s, "kit-n", router, nets, set(), t0 + timedelta(minutes=15 * k))
    case("unknown_device", "router present during learning is not flagged",
         nb.process(s, "kit-n", router, nets, set(), now - timedelta(hours=1)) == [])
    stranger = {"neighbors": [{"ip": "192.168.7.99", "mac": "de:ad:00:00:00:09"}], "self_macs": []}
    first = nb.process(s, "kit-n", stranger, nets, set(), now - timedelta(minutes=30))
    second = nb.process(s, "kit-n", stranger, nets, set(), now - timedelta(minutes=10))
    case("unknown_device", "stranger flagged on its second sighting only", first == [] and len(second) == 1)
    case("unknown_device", "same MAC on the known list is not flagged",
         nb.process(s, "kit-n", stranger, nets, {"de:ad:00:00:00:09"}, now) == [])
    s.query(NetworkNeighbor).delete()
    s.commit()

    # 3. CPU anomaly: a spike against 3 weeks of normal, and normal alone.
    rnd = random.Random(7)
    pts, t = [], now - timedelta(days=21)
    while t <= now:
        pts.append((t, 20 + rnd.uniform(-2, 2)))
        t += timedelta(minutes=5)
    case("anomaly", "normal traffic gives no anomaly", anomaly.check(pts, now) is None)
    spiked = [(t, 97.0 if t > now - timedelta(minutes=15) else v) for t, v in pts]
    case("anomaly", "15 min of 97% CPU against a 20% norm is flagged", anomaly.check(spiked, now) is not None)
    case("anomaly", "same spike with only 5 days of history stays silent", anomaly.check(
        [(t, v) for t, v in spiked if t > now - timedelta(days=5)], now) is None)

    # 4. Large USB copy and new listening port (existing detectors, same harness).
    big = {"event_type": "usb_copy_summary", "data": {"volume": "S", "mount": "/m", "bytes_added": 1 << 20,
                                                      "total_added": 900 << 20}}
    small = {"event_type": "usb_copy_summary", "data": {"volume": "S", "mount": "/m", "bytes_added": 1 << 20,
                                                        "total_added": 5 << 20}}
    asyncio.run(eng.evaluate_event(dev("kit-u1"), big))
    asyncio.run(eng.evaluate_event(dev("kit-u2"), small))
    case("usb_copy", "900 MB copy opens a warning", "usb_large_copy" in rules_for(s, "kit-u1"))
    case("usb_copy", "5 MB copy opens nothing", rules_for(s, "kit-u2") == set())
    base = {"status": "ok", "data": {"ports": [{"port": 22, "address": "0.0.0.0", "pid": 1}]}}
    more = {"status": "ok", "data": {"ports": [{"port": 22, "address": "0.0.0.0", "pid": 1},
                                               {"port": 4444, "address": "0.0.0.0", "pid": 9}]}}
    asyncio.run(eng._evaluate_listeners(dev("kit-p"), base, now))
    asyncio.run(eng._evaluate_listeners(dev("kit-p"), base, now))
    case("new_port", "unchanged ports open nothing", rules_for(s, "kit-p") == set())
    asyncio.run(eng._evaluate_listeners(dev("kit-p"), more, now))
    case("new_port", "a new listener on 4444 opens a warning", "new_listener_4444" in rules_for(s, "kit-p"))

    s.query(Alert).filter(Alert.device_id.like("kit-%")).delete(synchronize_session=False)
    s.commit()
    s.close()


def main() -> int:
    with TestClient(app):
        run()
    width = max(len(d) for d, _, _ in RESULTS)
    lines = [f"{'PASS' if ok else 'FAIL'}  {d:<{width}}  {n}" for d, n, ok in RESULTS]
    bad = sum(1 for *_, ok in RESULTS if not ok)
    lines.append(f"\n{len(RESULTS) - bad}/{len(RESULTS)} cases behave. Server rules and Linux collectors only; "
                 "not Windows, not a real network, not real malware.")
    print("\n".join(lines))
    log = ROOT / "logs"
    log.mkdir(exist_ok=True)
    (log / "detection-kit.txt").write_text("\n".join(lines) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
