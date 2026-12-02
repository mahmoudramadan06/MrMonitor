import jwt as _jwt
from server import security


def test_jwt_without_exp_rejected():
    tok = _jwt.encode({"sub": "x"}, security._jwt_secret(), algorithm="HS256")
    assert security.decode_jwt(tok) is None


def test_jwt_roundtrip_ok():
    tok, _ = security.issue_jwt("bob", "admin")
    assert security.decode_jwt(tok)["sub"] == "bob"


def test_password_iteration_bound():
    h = security.hash_password("pw-12345678")
    assert security.verify_password("pw-12345678", h)
    algo, _, salt, hx = h.split("$")
    assert not security.verify_password("pw-12345678", f"{algo}$999999999${salt}${hx}")
