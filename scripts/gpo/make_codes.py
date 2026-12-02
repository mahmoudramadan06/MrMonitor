#!/usr/bin/env python3
"""Mint one single-use enrollment code per PC for a GPO rollout.

Usage:  MRM_ADMIN_PASSWORD=... python3 scripts/gpo/make_codes.py \
            --server https://mrm.corp.local:8443 --user admin --hosts pcs.txt --out /secure/codes \
            [--group Office] [--type user] [--ttl-hours 72] [--ca-file ca.pem]

pcs.txt: one computer name per line. Writes <out>/<COMPUTERNAME>.code (upper case name). Codes are
single use and expire, so a leaked file is useless after the PC enrolls or the TTL ends. Put <out>
on a share only Domain Computers can read, and delete it after the rollout. The password is read
from the environment, never from the command line."""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path


def call(base: str, path: str, body: dict, token: str | None, ctx) -> dict:
    req = urllib.request.Request(base.rstrip("/") + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read())


def safe_name(n: str) -> str:
    n = n.strip().upper()
    ok = n and len(n) <= 63 and all(c.isalnum() or c in "-_" for c in n)
    if not ok:
        raise ValueError(f"bad computer name: {n!r}")
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--hosts", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--group", default="Ungrouped")
    ap.add_argument("--type", default="user", choices=["user", "server"])
    ap.add_argument("--ttl-hours", type=int, default=72)
    ap.add_argument("--ca-file", default="")
    a = ap.parse_args(argv)
    pw = os.environ.get("MRM_ADMIN_PASSWORD")
    if not pw:
        print("set MRM_ADMIN_PASSWORD in the environment", file=sys.stderr)
        return 2
    names = [safe_name(x) for x in Path(a.hosts).read_text().splitlines() if x.strip() and not x.startswith("#")]
    ctx = ssl.create_default_context(cafile=a.ca_file or None)
    tok = call(a.server, "/api/v1/auth/login", {"username": a.user, "password": pw}, None, ctx)["token"]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for n in names:
        r = call(a.server, "/api/v1/enrollment-codes",
                 {"group": a.group, "type": a.type, "ttl_hours": a.ttl_hours}, tok, ctx)
        p = out / f"{n}.code"
        p.write_text(r["code"])
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    print(f"wrote {len(names)} codes to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
