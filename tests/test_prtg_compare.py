import pytest
from types import SimpleNamespace as D

from server.prtg_compare import compare, norm_host, parse_prtg_csv


def test_parse_variants():
    a = parse_prtg_csv("\ufeffDevice,Host\nSRV01,10.0.0.5\n,\nPC7,pc7.corp.local\n")
    assert a == [{"name": "SRV01", "host": "10.0.0.5"}, {"name": "PC7", "host": "pc7.corp.local"}]
    b = parse_prtg_csv("Host;Name\n10.0.0.9;web\n")
    assert b == [{"name": "web", "host": "10.0.0.9"}]
    for bad in ("", "a,b\n1,2\n"):
        with pytest.raises(ValueError):
            parse_prtg_csv(bad)


def test_compare_matches_by_name_short_name_or_ip():
    devs = [D(id="1", hostname="srv01", display_name=None, ip_address="10.0.0.5", type="server"),
            D(id="2", hostname="PC7", display_name=None, ip_address=None, type="user"),
            D(id="3", hostname="lonely", display_name=None, ip_address=None, type="user")]
    rows = parse_prtg_csv("Device,Host\nSRV01.corp.local,10.0.0.5\npc7,\nghost,10.9.9.9\n")
    r = compare(rows, devs)
    assert r["matched"] == 2
    assert [m["name"] for m in r["missing_agent"]] == ["ghost"]
    assert [e["hostname"] for e in r["not_in_prtg"]] == ["lonely"]
    assert norm_host("A.B.C") == "a" and norm_host("1.2.3.4") == "1.2.3.4"


def test_endpoint_end_to_end():
    from tests.test_search import _ensure_up
    from tests.test_rbac import TestClient, _hdr, _login, app
    _ensure_up()
    from server.db import Device, SessionLocal
    s = SessionLocal()
    if s.get(Device, "prtg-1") is None:
        s.add(Device(id="prtg-1", hostname="prtg-host-a", type="server", token_hash="t", revoked=False))
        s.commit()
    try:
        with TestClient(app) as c:
            h = _hdr(_login(c, "admin", "ChangeMe!2026"))
            r = c.post("/api/v1/prtg-compare", json={"csv": "Device,Host\nPRTG-HOST-A.corp,\nnobody,\n"}, headers=h)
            assert r.status_code == 200, r.text
            j = r.json()
            assert j["matched"] == 1 and j["missing_agent"][0]["name"] == "nobody"
            assert c.post("/api/v1/prtg-compare", json={"csv": "x,y\n1,2\n"}, headers=h).status_code == 400
            assert c.post("/api/v1/prtg-compare", json={"csv": "Device\na\n"}).status_code in (401, 403)
    finally:
        d = s.get(Device, "prtg-1")
        if d:
            s.delete(d)
            s.commit()
        s.close()
