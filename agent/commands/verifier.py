"""Command verification: pinned Ed25519 key, expiry, nonce replay cache, strict schemas."""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NONCE_TTL_S = 600


class CommandRejected(Exception):
    pass


# Strict parameter schemas: type name -> {param: python type}
COMMAND_SCHEMAS: dict[str, dict[str, Any]] = {
    "process.kill": {"pid": int, "create_time": (int, float)},
    "service.start": {"name": str},
    "service.stop": {"name": str},
    "service.restart": {"name": str},
    "agent.refresh": {},
    "agent.restart": {},
    "agent.fetch_logs": {},
    "inventory.refresh": {},
    "system.reboot": {"confirm_hostname": str},
    "program.start": {"path": str},
    "defender.scan": {"scan_type": str},
    "defender.update_signatures": {},
    "updates.install": {"confirm_hostname": str},
    "agent.uninstall": {"password": str},
}


def canonical_params(params: dict[str, Any]) -> str:
    return json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def signing_string(command: dict[str, Any]) -> str:
    params_hash = hashlib.sha256(canonical_params(command["params"]).encode()).hexdigest()
    return "|".join([
        "v1", command["id"], command["device_id"], command["type"], params_hash,
        command["issued_at"], command["expires_at"], command["nonce"],
    ])


def _parse_ts(value: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


class CommandVerifier:
    def __init__(self, public_key_b64: str, device_id: str) -> None:
        self.public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        self.device_id = device_id
        self._seen_nonces: dict[str, float] = {}

    def verify(self, command: dict[str, Any], signature_b64: str, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        for field in ("id", "device_id", "type", "params", "issued_at", "expires_at", "nonce"):
            if field not in command:
                raise CommandRejected(f"missing_field:{field}")
        if command["device_id"] != self.device_id:
            raise CommandRejected("wrong_device")
        if command["type"] not in COMMAND_SCHEMAS:
            raise CommandRejected("command_type_not_allowed")
        try:
            expires = _parse_ts(command["expires_at"])
        except Exception:
            raise CommandRejected("bad_expiry")
        if expires < now:
            raise CommandRejected("expired")
        if _parse_ts(command["issued_at"]) > now + 300:
            raise CommandRejected("issued_in_future")
        nonce = command["nonce"]
        self._expire_nonces(now)
        if nonce in self._seen_nonces:
            raise CommandRejected("nonce_replay")
        try:
            self.public_key.verify(
                base64.b64decode(signature_b64), signing_string(command).encode()
            )
        except InvalidSignature:
            raise CommandRejected("bad_signature")
        self._validate_params(command["type"], command["params"])
        self._seen_nonces[nonce] = now

    def _expire_nonces(self, now: float) -> None:
        cutoff = now - NONCE_TTL_S
        self._seen_nonces = {k: v for k, v in self._seen_nonces.items() if v >= cutoff}

    @staticmethod
    def _validate_params(command_type: str, params: Any) -> None:
        schema = COMMAND_SCHEMAS[command_type]
        if not isinstance(params, dict):
            raise CommandRejected("params_not_object")
        for key, expected in schema.items():
            if key not in params:
                raise CommandRejected(f"missing_param:{key}")
            value = params[key]
            if isinstance(value, bool) or not isinstance(value, expected):
                raise CommandRejected(f"bad_param_type:{key}")
        extra = set(params) - set(schema)
        if extra:
            raise CommandRejected(f"unexpected_params:{sorted(extra)}")
