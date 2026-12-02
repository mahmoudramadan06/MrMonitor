"""TLS + certificate pinning for the agent/server channel.

Covers: self-signed generation, the fingerprint agents pin, uvicorn ssl wiring
(including the Windows service entry and the systemd unit), the agent's SSL
context modes, and a real WSS handshake against a TLS server where a wrong pin
must refuse the connection.
"""
from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
import threading
import time

import pytest


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# --------------------------------------------------------------------- server side
def test_generate_self_signed_covers_loopback_and_host(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from server import tls

    cert_path, key_path = tls.generate_self_signed("192.168.1.50", tmp_path)
    assert cert_path.exists() and key_path.exists()

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns = set(san.get_values_for_type(x509.DNSName))
    ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert "localhost" in dns
    assert "127.0.0.1" in ips and "192.168.1.50" in ips

    # the key parses back as a usable RSA key
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    assert key.key_size == 2048

    if hasattr(__import__("os"), "geteuid"):  # POSIX: the private key is not world-readable
        assert oct(key_path.stat().st_mode)[-3:] == "600"


def test_cert_fingerprint_is_sha256_of_der(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from server import tls

    cert_path, _ = tls.generate_self_signed("", tmp_path)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    expected = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert tls.cert_fingerprint(cert_path) == expected


def test_ssl_kwargs_off_by_default_and_from_env(tmp_path, monkeypatch):
    from server import tls

    monkeypatch.delenv("MRM_TLS_CERT", raising=False)
    monkeypatch.delenv("MRM_TLS_KEY", raising=False)
    assert tls.configured_paths() is None
    assert tls.ssl_kwargs() == {}          # plain HTTP installs keep working

    cert_path, key_path = tls.generate_self_signed("", tmp_path)
    monkeypatch.setenv("MRM_TLS_CERT", str(cert_path))
    monkeypatch.setenv("MRM_TLS_KEY", str(key_path))
    assert tls.ssl_kwargs() == {"ssl_certfile": str(cert_path), "ssl_keyfile": str(key_path)}

    # half-configured is not TLS: both files are required
    monkeypatch.delenv("MRM_TLS_KEY")
    assert tls.ssl_kwargs() == {}


def test_service_entry_and_unit_carry_the_ssl_arguments(monkeypatch, tmp_path):
    from server import service as svc
    from server import tls

    cert_path, key_path = tls.generate_self_signed("", tmp_path)
    monkeypatch.setenv("MRM_TLS_CERT", str(cert_path))
    monkeypatch.setenv("MRM_TLS_KEY", str(key_path))

    entry = svc.WINDOWS_ENTRY.format(root="/repo", name="MrMonitorServer",
                                     display="MrMonitor Server", host="0.0.0.0", port=8097)
    compile(entry, "server_service_entry.py", "exec")
    assert "ssl_kwargs()" in entry

    unit = svc.SYSTEMD_UNIT.format(display="d", python="py", host="h", port=1, root="/r",
                                   tls_flags=f" --ssl-certfile {cert_path} --ssl-keyfile {key_path}")
    assert f"--ssl-certfile {cert_path}" in unit and f"--ssl-keyfile {key_path}" in unit


# ---------------------------------------------------------------------- agent side
def test_agent_ssl_context_modes():
    from agent.config import AgentConfig
    from agent.core.client import AgentClient

    def client(url: str, **cfg) -> AgentClient:
        c = AgentClient.__new__(AgentClient)      # only cfg is needed for URL/ssl logic
        c.cfg = AgentConfig(server_url=url, **cfg)
        return c

    plain = client("http://10.0.0.5:8080")
    assert plain._ws_url() == "ws://10.0.0.5:8080/ws/agent"
    assert plain._ssl_context() is None

    secure = client("https://10.0.0.5:8080")
    assert secure._ws_url() == "wss://10.0.0.5:8080/ws/agent"
    ctx = secure._ssl_context()
    assert ctx is not None and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname

    insecure = client("https://10.0.0.5:8080", verify_tls=False)
    ctx = insecure._ssl_context()
    assert ctx.verify_mode == ssl.CERT_NONE and not ctx.check_hostname


def test_check_cert_pin():
    from agent.core.client import check_cert_pin

    der = b"some certificate bytes"
    digest = hashlib.sha256(der).hexdigest()

    check_cert_pin(der, digest)                                   # match passes
    check_cert_pin(der, digest.upper())                            # case-insensitive
    check_cert_pin(der, ":".join(digest[i:i + 2] for i in range(0, len(digest), 2)))
    check_cert_pin(None, None)                                     # no pin, nothing to check

    with pytest.raises(ConnectionError, match="pin mismatch"):
        check_cert_pin(der, "00" * 32)
    with pytest.raises(ConnectionError, match="no certificate"):
        check_cert_pin(None, digest)                               # pin set, plain HTTP


# ------------------------------------------------------------- real WSS handshake
def test_wss_handshake_enforces_the_pin(tmp_path):
    """A TLS server with our generated cert: the right pin connects, a wrong pin refuses."""
    import uvicorn
    import websockets

    from agent.core.client import check_cert_pin, peer_cert_der
    from server.service import serve_without_signals
    from server.tls import cert_fingerprint, generate_self_signed

    cert_path, key_path = generate_self_signed("127.0.0.1", tmp_path)
    pin = cert_fingerprint(cert_path)

    async def app(scope, receive, send):
        if scope["type"] != "websocket":
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await receive()                       # websocket.connect
        await send({"type": "websocket.accept"})
        await receive()                       # the client's "ping"
        await send({"type": "websocket.send", "text": "pong"})
        await send({"type": "websocket.close"})

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                            ssl_certfile=str(cert_path), ssl_keyfile=str(key_path))
    server = uvicorn.Server(config)

    def run() -> None:
        loop = asyncio.SelectorEventLoop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(serve_without_signals(server))
        finally:
            loop.close()

    threading.Thread(target=run, daemon=True).start()

    # A pinning client trusts the self-signed leaf by loading it as its trust anchor.
    ctx = ssl.create_default_context(cafile=str(cert_path))
    url = f"wss://127.0.0.1:{port}/ws"
    reply = None
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            async def once():
                async with websockets.connect(url, ssl=ctx) as ws:
                    der = peer_cert_der(ws)
                    check_cert_pin(der, pin)
                    await ws.send("ping")
                    return await ws.recv()
            reply = asyncio.run(once())
            break
        except (OSError, ConnectionRefusedError, ssl.SSLError):
            time.sleep(0.5)
    assert reply == "pong"

    # The same server with a wrong pin is refused after the handshake.
    async def wrong_pin():
        async with websockets.connect(url, ssl=ctx) as ws:
            der = peer_cert_der(ws)
            check_cert_pin(der, "00" * 32)

    with pytest.raises(ConnectionError, match="pin mismatch"):
        asyncio.run(wrong_pin())


# ------------------------------------------------- pin holds before any secret is sent
def _tls_server(tmp_path, seen):
    """TLS HTTP server that records every request it receives, on a fresh self-signed cert."""
    import uvicorn

    from server.service import serve_without_signals
    from server.tls import generate_self_signed

    cert_path, key_path = generate_self_signed("127.0.0.1", tmp_path)

    async def app(scope, receive, send):
        if scope["type"] == "http":
            seen.append(dict(scope["headers"]))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                           ssl_certfile=str(cert_path), ssl_keyfile=str(key_path)))

    def run():
        loop = asyncio.SelectorEventLoop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(serve_without_signals(server))
        finally:
            loop.close()

    threading.Thread(target=run, daemon=True).start()
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.2)
    return cert_path, port


def test_pinned_context_refuses_wrong_pin_and_accepts_the_right_one(tmp_path):
    import httpx

    from agent.core.pinning import pinned_ssl_context
    from server.tls import cert_fingerprint

    seen = []
    cert_path, port = _tls_server(tmp_path, seen)
    url = f"https://127.0.0.1:{port}"
    with pytest.raises(ConnectionError, match="pin mismatch"):
        pinned_ssl_context(url, "00" * 32)
    assert seen == []                                    # the refusal happened with no HTTP request sent

    ctx = pinned_ssl_context(url, cert_fingerprint(cert_path).upper())
    assert httpx.get(url, verify=ctx).text == "ok"


def test_pinned_context_trusts_only_the_pinned_certificate(tmp_path):
    """After pinning, a different server (other cert) on the same context must fail the handshake."""
    import httpx

    from agent.core.pinning import pinned_ssl_context
    from server.tls import cert_fingerprint

    a_dir, b_dir = tmp_path / "a", tmp_path / "b"
    a_dir.mkdir(); b_dir.mkdir()
    seen_a, seen_b = [], []
    cert_a, port_a = _tls_server(a_dir, seen_a)
    _, port_b = _tls_server(b_dir, seen_b)
    ctx = pinned_ssl_context(f"https://127.0.0.1:{port_a}", cert_fingerprint(cert_a))
    with pytest.raises(httpx.HTTPError):
        httpx.get(f"https://127.0.0.1:{port_b}", verify=ctx)
    assert seen_b == []                                  # the impostor never received a request
