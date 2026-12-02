"""Certificate pinning that holds BEFORE any secret is sent.

A pin is the SHA-256 of the server certificate (DER). `pinned_ssl_context` fetches the
certificate the server presents, refuses unless it matches the pin, and returns a context
that trusts only that exact certificate. The enrollment code, the device token and the
Authorization header are only ever sent on a connection built with that context, so a
server with a different certificate never sees them.
"""
from __future__ import annotations

import hashlib
import socket
import ssl
from urllib.parse import urlsplit


def normalize_pin(pin: str) -> str:
    return pin.strip().lower().replace(":", "")


def fetch_server_der(host: str, port: int, timeout: float = 10.0) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                      # identity is decided by the pin, below
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ConnectionError("server presented no certificate; a pin is configured")
    return der


def pinned_ssl_context(server_url: str, pin: str, timeout: float = 10.0) -> ssl.SSLContext:
    parts = urlsplit(server_url if "//" in server_url else "https://" + server_url)
    host = parts.hostname or ""
    port = parts.port or 443
    der = fetch_server_der(host, port, timeout)
    actual = hashlib.sha256(der).hexdigest()
    wanted = normalize_pin(pin)
    if actual != wanted:
        raise ConnectionError(f"server certificate pin mismatch: expected {wanted}, got {actual}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
    ctx.check_hostname = False                            # the pinned certificate is the identity
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
