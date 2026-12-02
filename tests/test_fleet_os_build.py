from server.api.routes_fleet import os_build


def test_build_parsing():
    assert os_build("10.0.19045") == 19045
    assert os_build("Microsoft Windows [Version 10.0.19045.3693]") == 19045
    assert os_build("10.0.22631.3007") == 22631
    assert os_build("24.04") is None
    assert os_build(None) is None


def test_search_filter_end_to_end():
    from tests.test_search import _ensure_up
    from tests.test_rbac import TestClient, _hdr, _login, app
    _ensure_up()
    from server.db import Device, SessionLocal
    s = SessionLocal()
    for i, v in (("osb-1", "10.0.19044"), ("osb-2", "10.0.22631"), ("osb-3", "weird")):
        if s.get(Device, i) is None:
            s.add(Device(id=i, hostname=f"osb-host-{i}", type="user", os="Windows", os_version=v,
                         token_hash="t", revoked=False))
    s.commit()
    try:
        with TestClient(app) as c:
            r = c.post("/api/v1/fleet-search", json={"os_build_below": 19045},
                       headers=_hdr(_login(c, "admin", "ChangeMe!2026")))
            assert r.status_code == 200, r.text
            names = {x["hostname"] for x in r.json()["rows"]}
            assert "osb-host-osb-1" in names and "osb-host-osb-2" not in names
            assert "osb-host-osb-3" in r.json()["os_unknown"]
    finally:
        for i in ("osb-1", "osb-2", "osb-3"):
            d = s.get(Device, i)
            if d:
                s.delete(d)
        s.commit()
        s.close()
