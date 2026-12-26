"""SSL/TLS Certificate & Protocol Auditor."""

from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Dict, List


def audit_ssl(host: str, port: int = 443, timeout: float = 5.0) -> Dict[str, Any]:
    """Inspect TLS version, cipher suite, and certificate validity for a host."""
    ctx = ssl.create_default_context()
    findings: List[str] = []

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher = ssock.cipher()

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after_raw = cert.get("notAfter", "")
        not_before_raw = cert.get("notBefore", "")
        sans = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]

        days_remaining = None
        if not_after_raw:
            exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = (exp_dt - datetime.now(timezone.utc)).days
            if days_remaining < 0:
                findings.append(f"CRITICAL: Certificate expired {-days_remaining} days ago")
            elif days_remaining < 30:
                findings.append(f"WARNING: Certificate expires soon ({days_remaining} days remaining)")

        if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(f"HIGH: Deprecated protocol negotiated ({tls_version})")

        return {
            "host": host,
            "port": port,
            "tls_version": tls_version,
            "cipher": cipher[0] if cipher else "unknown",
            "cipher_bits": cipher[2] if cipher else 0,
            "common_name": subject.get("commonName", "N/A"),
            "issuer": issuer.get("organizationName", issuer.get("commonName", "N/A")),
            "valid_from": not_before_raw,
            "valid_until": not_after_raw,
            "days_remaining": days_remaining,
            "san_count": len(sans),
            "sans_sample": sans[:10],
            "findings": findings,
        }
    except ssl.SSLCertVerificationError as exc:
        return {"host": host, "port": port, "error": f"Certificate verification failed: {exc}", "findings": ["CRITICAL: Invalid/Untrusted SSL certificate"]}
    except Exception as exc:
        return {"host": host, "port": port, "error": str(exc), "findings": []}
