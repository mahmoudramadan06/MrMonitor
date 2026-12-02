import time
from server import totp
from tests.test_rbac import TestClient, app, _hdr, _make_user


def test_rfc6238_vector():
    # RFC 6238 appendix B, SHA-1, secret "12345678901234567890", T=59 -> 94287082 (6 digits: 287082)
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp._code(secret, 59 // 30) == "287082"
    assert totp._code(secret, 1111111109 // 30) == "081804"


def test_window_replay_and_garbage():
    s = totp.new_secret(); now = 1_800_000_000
    c = totp._code(s, now // 30)
    step = totp.verify(s, c, now=now)
    assert step == now // 30
    assert totp.verify(s, c, now=now, last_step=step) is None           # replay
    assert totp.verify(s, totp._code(s, now // 30 - 1), now=now) is not None   # 1 step drift ok
    assert totp.verify(s, totp._code(s, now // 30 - 3), now=now) is None      # too old
    for bad in ("", "abc", "12345", "1234567", None, "12 34 5"):
        assert totp.verify(s, bad, now=now) is None


def test_login_flow_with_2fa():
    with TestClient(app) as c:
        r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "ChangeMe!2026"})
        tok = r.json()["token"]
        _make_user(c, tok, "tfa", "operator")
        u = c.post("/api/v1/auth/login", json={"username": "tfa", "password": "Passw0rd!23456"}).json()["token"]
        sec = c.post("/api/v1/auth/2fa/setup", headers=_hdr(u)).json()["secret"]
        # not active until proven
        assert c.post("/api/v1/auth/login", json={"username": "tfa", "password": "Passw0rd!23456"}).status_code == 200
        assert c.post("/api/v1/auth/2fa/enable", headers=_hdr(u), json={"otp": "000000"}).status_code == 403
        code = totp._code(sec, int(time.time() // 30))
        assert c.post("/api/v1/auth/2fa/enable", headers=_hdr(u), json={"otp": code}).status_code == 200
        L = lambda **kw: c.post("/api/v1/auth/login", json={"username": "tfa", "password": "Passw0rd!23456", **kw})
        assert L().status_code == 401 and L().json()["detail"] == "otp_required"
        assert L(otp="123456").json()["detail"] == "invalid_otp"
        assert L(otp=code).status_code == 401                               # same code reused: replay blocked
        nxt = totp._code(sec, int(time.time() // 30) + 1)
        assert L(otp=nxt).status_code == 200
        assert c.post("/api/v1/auth/login", json={"username": "tfa", "password": "wrong", "otp": nxt}).status_code == 401
        # disable needs password + fresh code
        assert c.post("/api/v1/auth/2fa/disable", headers=_hdr(u), json={"password": "x", "otp": "1"}).status_code == 403
        real = time.time
        totp.time.time = lambda: real() + 60          # two steps later (a real user waits for the next code)
        nn = totp._code(sec, int(real() // 30) + 2)
        assert c.post("/api/v1/auth/2fa/disable", headers=_hdr(u), json={"password": "Passw0rd!23456", "otp": nn}).status_code == 200
        totp.time.time = real
        assert L().status_code == 200
