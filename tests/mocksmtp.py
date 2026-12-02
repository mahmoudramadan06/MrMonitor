"""Minimal in-process SMTP server for tests: STARTTLS + AUTH LOGIN, records mail."""
from __future__ import annotations

import base64
import os
import socket
import socketserver
import ssl
import threading

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


class MockSMTPServer:
    """Speaks just enough SMTP for smtplib: EHLO, STARTTLS, AUTH LOGIN, MAIL/RCPT/DATA."""

    def __init__(self, password: str | None = None, implicit_tls: bool = False) -> None:
        self.implicit_tls = implicit_tls          # SMTPS (port 465 style): TLS from the first byte
        self.expected_password = password
        self.messages: list[dict] = []
        self.auth: list[tuple[str, str]] = []
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(os.path.join(FIXTURES, "smtp-cert.pem"),
                                  os.path.join(FIXTURES, "smtp-key.pem"))
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def setup(self) -> None:
                if outer.implicit_tls:
                    self.request = outer._ctx.wrap_socket(self.request, server_side=True)
                super().setup()

            def handle(self) -> None:
                self._send("220 mock.local ESMTP ready")
                tls = False
                mail_from = ""
                rcpts: list[str] = []
                in_data = False
                buf: list[str] = []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    text = line.decode("utf-8", "replace").rstrip("\r\n")
                    if in_data:
                        if text == ".":
                            outer.messages.append({"from": mail_from, "to": rcpts,
                                                   "data": "\n".join(buf)})
                            buf, rcpts = [], []
                            in_data = False
                            self._send("250 2.0.0 queued")
                        else:
                            buf.append(text)
                        continue
                    upper = text.upper()
                    if upper.startswith("EHLO") or upper.startswith("HELO"):
                        self._send("250-mock.local")
                        self._send("250-AUTH LOGIN PLAIN")
                        self._send("250-STARTTLS")
                        self._send("250 8BITMIME")
                    elif upper == "STARTTLS":
                        self._send("220 2.0.0 ready for TLS")
                        self.connection = outer._ctx.wrap_socket(self.connection, server_side=True)
                        self.rfile = self.connection.makefile("rb")
                        self.wfile = self.connection.makefile("wb")
                        tls = True
                    elif upper.startswith("AUTH LOGIN"):
                        parts = text.split()
                        if len(parts) >= 3:  # client sent the username as an initial response
                            user = base64.b64decode(parts[2]).decode()
                        else:
                            self._send("334 " + base64.b64encode(b"Username:").decode())
                            user = base64.b64decode(self.rfile.readline().strip()).decode()
                        self._send("334 " + base64.b64encode(b"Password:").decode())
                        password = base64.b64decode(self.rfile.readline().strip()).decode()
                        outer.auth.append((user, password))
                        if outer.expected_password is not None and password != outer.expected_password:
                            self._send("535 5.7.8 Username and Password not accepted")
                        else:
                            self._send("235 2.7.0 authenticated")
                    elif upper.startswith("MAIL FROM"):
                        mail_from = text.split(":", 1)[1].strip().strip("<>")
                        self._send("250 ok")
                    elif upper.startswith("RCPT TO"):
                        rcpts.append(text.split(":", 1)[1].strip().strip("<>"))
                        self._send("250 ok")
                    elif upper == "DATA":
                        self._send("354 go ahead")
                        in_data = True
                    elif upper == "RSET":
                        mail_from, rcpts = "", []
                        self._send("250 ok")
                    elif upper == "QUIT":
                        self._send("221 bye")
                        return
                    else:
                        self._send("250 ok")

            def _send(self, text: str) -> None:
                self.wfile.write((text + "\r\n").encode())
                self.wfile.flush()

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "MockSMTPServer":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
