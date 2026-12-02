"""TLS for the agent/server channel: cert generation, the fingerprint agents pin,
and the uvicorn ssl arguments.

Off by default. Without MRM_TLS_CERT and MRM_TLS_KEY the server keeps serving
plain HTTP, which is the existing install path. Point both at a cert/key pair
(or run `python -m server.tls gen`) to serve HTTPS/WSS.

    python -m server.tls gen --host 192.168.1.10
    MRM_TLS_CERT=data/tls/cert.pem MRM_TLS_KEY=data/tls/key.pem python -m uvicorn server.main:app
    agent enroll --server https://192.168.1.10:8080 --pin <fingerprint>
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

from .config import DATA_DIR


def default_paths() -> tuple[Path, Path]:
    base = DATA_DIR / "tls"
    return base / "cert.pem", base / "key.pem"


def configured_paths() -> tuple[Path, Path] | None:
    """(cert, key) from the environment, or None when TLS is not configured."""
    cert = os.environ.get("MRM_TLS_CERT", "").strip()
    key = os.environ.get("MRM_TLS_KEY", "").strip()
    if cert and key:
        return Path(cert), Path(key)
    return None


def ssl_kwargs() -> dict[str, str]:
    """uvicorn ssl arguments, or {} when TLS is not configured."""
    paths = configured_paths()
    if not paths:
        return {}
    cert, key = paths
    return {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}


def cert_fingerprint(cert_path: str | Path) -> str:
    """SHA-256 of the certificate DER, lowercase hex. This is what an agent pins."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def generate_self_signed(host: str = "", out_dir: str | Path | None = None,
                         days: int = 825) -> tuple[Path, Path]:
    """Write a self-signed cert/key pair. Returns (cert_path, key_path).

    The certificate covers localhost, 127.0.0.1 and `host` (IP or DNS name), so
    the same file works for a LAN address and for a loopback test.
    """
    import ipaddress
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    out = Path(out_dir) if out_dir else DATA_DIR / "tls"
    out.mkdir(parents=True, exist_ok=True)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    common_name = host or "MrMonitor"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    names: list[x509.GeneralName] = [x509.DNSName("localhost")]
    for candidate in ("127.0.0.1", host):
        if not candidate:
            continue
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(candidate)))
        except ValueError:
            names.append(x509.DNSName(candidate))

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_path = out / "cert.pem"
    key_path = out / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return cert_path, key_path


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="server.tls", description="MrMonitor TLS certificates")
    sub = parser.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("gen", help="generate a self-signed cert/key pair")
    gen.add_argument("--host", default="", help="server IP or DNS name agents connect to")
    gen.add_argument("--out", default="", help="directory to write cert.pem/key.pem into")
    gen.add_argument("--days", type=int, default=825)
    sub.add_parser("fingerprint", help="print the SHA-256 fingerprint agents pin")
    args = parser.parse_args(argv)

    if args.cmd == "gen":
        cert, key = generate_self_signed(args.host, args.out or None, args.days)
        print(f"cert: {cert}")
        print(f"key:  {key}")
        print(f"pin:  {cert_fingerprint(cert)}")
        print("\nServe with:")
        print(f"  MRM_TLS_CERT={cert} MRM_TLS_KEY={key} python -m uvicorn server.main:app "
              f"--host 0.0.0.0 --port 8080")
        print("Enroll agents with:")
        print(f"  python -m agent enroll --server https://<host>:8080 --pin "
              f"{cert_fingerprint(cert)}")
        return 0

    paths = configured_paths()
    if not paths:
        print("error: set MRM_TLS_CERT and MRM_TLS_KEY", file=sys.stderr)
        return 1
    print(cert_fingerprint(paths[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
