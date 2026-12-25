"""Generate self-signed TLS certificates for local Docker/Nginx testing ONLY.

Uses the project's ``cryptography`` dependency so it works identically on
Windows and Linux without requiring an external ``openssl`` binary. Do NOT use
self-signed certificates in internet-facing production deployments.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_self_signed_cert(
    output_dir: Path,
    *,
    common_name: str = "localhost",
    days: int = 30,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    cert_path = output_dir / "ids.crt"
    key_path = output_dir / "ids.key"

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AI-IDS-IPS Dev Only"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.now(UTC)
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(common_name),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

    key_path.write_bytes(key_bytes)
    cert_path.write_bytes(cert_bytes)
    if os.name != "nt":
        key_path.chmod(0o600)
        cert_path.chmod(0o644)
    return cert_path, key_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate self-signed dev TLS cert/key for Nginx."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("docker/certs"),
        help="Target directory (default: docker/certs)",
    )
    parser.add_argument("--common-name", default="localhost")
    parser.add_argument("--days", type=int, default=30)
    args = parser.parse_args()
    cert_path, key_path = generate_self_signed_cert(
        args.output_dir, common_name=args.common_name, days=args.days
    )
    print(f"Generated dev cert: {cert_path}")
    print(f"Generated dev key:  {key_path} (DO NOT COMMIT)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
