"""Enrollment handshake: one-time code -> device_id + long-term token."""
from __future__ import annotations

import logging
from typing import Any

import httpx

from ..config import AgentConfig, hardware_fingerprint

log = logging.getLogger("agent.enroll")


class EnrollmentError(Exception):
    pass


def enroll(cfg: AgentConfig, code: str, adapter_info: dict[str, str], *, timeout: float = 20.0) -> AgentConfig:
    url = cfg.server_url.rstrip("/") + "/api/v1/agent/enroll"
    payload = {
        "code": code.strip().upper(),
        "hw_fingerprint": hardware_fingerprint(),
        "hostname": adapter_info.get("hostname", "unknown"),
        "os": adapter_info.get("os"),
        "os_version": adapter_info.get("os_version"),
        "arch": adapter_info.get("arch"),
        "agent_version": __import__("agent").__version__,
    }
    verify: Any = cfg.ca_file or cfg.verify_tls
    if cfg.server_pin_sha256:
        # Pin first: the enrollment code and hardware fingerprint go only to a server
        # that presents the pinned certificate.
        from .pinning import pinned_ssl_context

        try:
            verify = pinned_ssl_context(cfg.server_url, cfg.server_pin_sha256)
        except (OSError, ConnectionError) as exc:
            raise EnrollmentError(str(exc)) from exc
    try:
        response = httpx.post(url, json=payload, timeout=timeout, verify=verify)
    except httpx.HTTPError as exc:
        raise EnrollmentError(f"cannot reach server: {exc}") from exc
    if response.status_code != 201:
        detail: Any
        try:
            detail = response.json().get("detail")
        except Exception:
            detail = response.text[:200]
        raise EnrollmentError(f"enrollment rejected ({response.status_code}): {detail}")
    data = response.json()
    cfg.device_id = data["device_id"]
    cfg.device_token = data["device_token"]
    cfg.server_public_key = data.get("server_public_key")
    cfg.save()
    log.info("enrolled as %s", cfg.device_id)
    return cfg
