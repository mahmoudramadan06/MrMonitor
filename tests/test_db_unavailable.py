"""A locked or full database answers 503 with Retry-After, never a bare 500 (production resilience)."""
from __future__ import annotations

from sqlalchemy.exc import OperationalError

from tests.test_rbac import TestClient, _login, app


def test_locked_and_full_database_give_503_other_errors_500():
    from server.api import routes_fleet
    with TestClient(app, raise_server_exceptions=False) as c:
        h = {"Authorization": "Bearer " + _login(c)}
        orig = routes_fleet.run_search
        try:
            for text, code in (("database is locked", 503), ("database or disk is full", 503), ("no such column", 500)):
                def boom(*a, _t=text, **k):
                    raise OperationalError("stmt", {}, Exception(_t))
                routes_fleet.run_search = boom
                r = c.post("/api/v1/fleet-search", json={"software": "x"}, headers=h)
                assert r.status_code == code, text
                if code == 503:
                    assert r.headers["retry-after"] == "10"
        finally:
            routes_fleet.run_search = orig
