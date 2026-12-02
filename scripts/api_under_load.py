"""Measure dashboard API latency while simulated agents are connected.
Usage: python3 scripts/api_under_load.py --server http://127.0.0.1:8095 --seconds 30
Prints p50/p95/max per endpoint; exit 1 when any p95 is above --limit-ms."""
from __future__ import annotations

import argparse
import statistics
import sys
import time

import httpx

ENDPOINTS = [("GET", "/api/v1/overview", None), ("GET", "/api/v1/devices", None),
             ("GET", "/api/v1/alerts?limit=200", None), ("GET", "/api/v1/posture", None),
             ("POST", "/api/v1/fleet-search", {"os_contains": "windows"}),
             ("POST", "/api/v1/fleet-search", {"os_build_below": 22000}),
             ("GET", "/api/v1/search?q=a", None)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8095")
    ap.add_argument("--password", default="ChangeMe!2026")
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--limit-ms", type=float, default=1500)
    a = ap.parse_args()
    c = httpx.Client(base_url=a.server, timeout=30)
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": a.password})
    tok = r.json().get("access_token") or r.json().get("token")
    h = {"Authorization": f"Bearer {tok}"}
    lat: dict[str, list[float]] = {}
    bad = 0
    end = time.time() + a.seconds
    while time.time() < end:
        for m, p, body in ENDPOINTS:
            t = time.perf_counter()
            resp = c.request(m, p, json=body, headers=h)
            ms = (time.perf_counter() - t) * 1000
            lat.setdefault(f"{m} {p} {body or ''}", []).append(ms)
            if resp.status_code >= 500:
                bad += 1
        time.sleep(0.2)
    worst = 0.0
    for k, v in lat.items():
        v.sort()
        p95 = v[int(len(v) * 0.95) - 1] if len(v) > 1 else v[0]
        worst = max(worst, p95)
        print(f"{k:70s} n={len(v):3d} p50={statistics.median(v):7.1f} p95={p95:7.1f} max={v[-1]:7.1f}")
    print(f"5xx responses: {bad}")
    return 1 if bad or worst > a.limit_ms else 0


if __name__ == "__main__":
    sys.exit(main())
