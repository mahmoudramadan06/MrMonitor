"""Tokens, password hashing, command signing and JWT for the monitor server."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .config import DATA_DIR

_KEY_DIR: Path = DATA_DIR / "keys"
_PRIVATE_KEY_PATH = _KEY_DIR / "server_signing_key.pem"
_PUBLIC_KEY_PATH = _KEY_DIR / "server_signing_key.pub.pem"
_JWT_SECRET_PATH = _KEY_DIR / "jwt_secret.bin"


def _ensure_keypair() -> Ed25519PrivateKey:
    if _PRIVATE_KEY_PATH.exists():
        with open(_PRIVATE_KEY_PATH, "rb") as fh:
            return serialization.load_pem_private_key(fh.read(), password=None)  # type: ignore[return-value]
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _PRIVATE_KEY_PATH.write_bytes(pem)
    os.chmod(_PRIVATE_KEY_PATH, 0o600)
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _PUBLIC_KEY_PATH.write_bytes(pub)
    return key


_PRIVATE_KEY: Ed25519PrivateKey = _ensure_keypair()


def public_key_b64() -> str:
    raw = _PRIVATE_KEY.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode()


def _jwt_secret() -> bytes:
    if _JWT_SECRET_PATH.exists():
        cur = _JWT_SECRET_PATH.read_bytes()
        if len(cur) >= 32:  # an empty or truncated file must never become the HMAC key
            return cur
    secret = secrets.token_bytes(48)
    tmp = _JWT_SECRET_PATH.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(secret)
    os.replace(tmp, _JWT_SECRET_PATH)
    return secret


# ---------------------------------------------------------------- tokens & hashes
def new_token(nbytes: int = 32) -> str:
    return secrets.token_hex(nbytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


def hash_password(password: str, *, iterations: int = 260_000) -> str:
    """PBKDF2-SHA256. Phase 1 only; Phase 3 replaces this with argon2id (spec 12.4)."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        n = int(iters)
        if not 1000 <= n <= 5_000_000:  # a tampered row must not turn every login into a CPU sink
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), n)
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


# ---------------------------------------------------------------- command signing
def canonical_params(params: dict[str, Any]) -> str:
    return json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def command_signing_string(command: dict[str, Any]) -> str:
    params_hash = sha256_hex(canonical_params(command["params"]))
    return "|".join(
        [
            "v1",
            command["id"],
            command["device_id"],
            command["type"],
            params_hash,
            command["issued_at"],
            command["expires_at"],
            command["nonce"],
        ]
    )


def sign_command(command: dict[str, Any]) -> str:
    sig = _PRIVATE_KEY.sign(command_signing_string(command).encode("utf-8"))
    return base64.b64encode(sig).decode()


def verify_command_signature(command: dict[str, Any], signature_b64: str, public_key_b64_str: str) -> bool:
    """Used by tests and by the agent-side verifier (same algorithm)."""
    try:
        raw_pub = base64.b64decode(public_key_b64_str)
        pub = Ed25519PublicKey.from_public_bytes(raw_pub)
        pub.verify(base64.b64decode(signature_b64), command_signing_string(command).encode("utf-8"))
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- admin JWT
def issue_jwt(username: str, role: str = "admin", ttl_minutes: int | None = None) -> tuple[str, datetime]:
    from .config import JWT_TTL_MIN

    ttl = ttl_minutes or JWT_TTL_MIN
    expires = datetime.now(timezone.utc) + timedelta(minutes=ttl)
    payload = {"sub": username, "role": role, "exp": expires, "iat": datetime.now(timezone.utc)}
    token = jwt.encode(payload, _jwt_secret(), algorithm="HS256")
    return token, expires


def decode_jwt(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, _jwt_secret(), algorithms=["HS256"], options={"require": ["exp", "sub"]})
    except Exception:
        return None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def monotonic_ms() -> int:
    return int(time.monotonic() * 1000)
