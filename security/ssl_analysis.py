from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit


def analyze_ssl(url: str, timeout_sec: float = 4.0) -> dict:
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
    except ValueError:
        parsed = None
        host = ""
    result = {"available": False, "valid": False, "hostname_match": False,
              "issuer": "", "expiration": None, "days_remaining": None,
              "expired": False, "error": None}
    if parsed is None or parsed.scheme.lower() != "https" or not host:
        result["error"] = "not_https"
        return result

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout_sec) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()
        result["available"] = True
        result["valid"] = True
        result["hostname_match"] = True
        issuer = dict(item for rdn in cert.get("issuer", ()) for item in rdn)
        result["issuer"] = issuer.get("organizationName") or issuer.get("commonName") or ""
        not_after = cert.get("notAfter")
        if not_after:
            expiration = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiration - datetime.now(timezone.utc)).days
            result["expiration"] = expiration.isoformat()
            result["days_remaining"] = days
            result["expired"] = days < 0
    except ssl.CertificateError as exc:
        result["error"] = f"certificate_error: {type(exc).__name__}"
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"certificate_verification_error: {type(exc).__name__}"
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
    except OSError as exc:
        result["error"] = f"connection_error: {type(exc).__name__}"
    return result
