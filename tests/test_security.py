"""Password hashing and JWT behaviour."""
from server.security import decode_jwt, hash_password, issue_jwt, verify_password


def test_password_hash_roundtrip():
    stored = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", stored)
    assert not verify_password("wrong password", stored)


def test_password_hash_is_salted():
    assert hash_password("same") != hash_password("same")


def test_jwt_roundtrip():
    token, expires = issue_jwt("admin", "admin")
    claims = decode_jwt(token)
    assert claims["sub"] == "admin" and claims["role"] == "admin"


def test_tampered_jwt_is_rejected():
    token, _ = issue_jwt("admin")
    assert decode_jwt(token[:-2] + "xx") is None
