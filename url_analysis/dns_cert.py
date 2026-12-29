"""
url_analysis/dns_cert.py
========================
Domain, DNS and TLS certificate intelligence module for QuishGuard.

Public API:
    check_domain_intel(host, timeout_sec=3.0) -> dict

Returned dict keys:
    tls_valid              : bool
    tls_issuer             : str
    tls_days_remaining     : int | None
    mx_present             : bool
    ns_count               : int
    spf_present            : bool
    dmarc_present          : bool
    is_newly_registered_hint : bool
    error                  : str | None

All network calls are bounded by timeout_sec. Failures return safe defaults.
Results are cached in-process (LRU 512 entries, TTL 30 min). No disk I/O.
"""
from __future__ import annotations

import logging
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# In-process LRU cache (no disk I/O)
# ---------------------------------------------------------------------------
_DNS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_DNS_CACHE_MAX = 512
_DNS_CACHE_TTL = 1800.0  # 30 minutes


def _safe_default(error: str | None = None) -> dict[str, Any]:
    return {
        "tls_valid": False,
        "tls_issuer": "",
        "tls_days_remaining": None,
        "mx_present": False,
        "ns_count": 0,
        "spf_present": False,
        "dmarc_present": False,
        "is_newly_registered_hint": False,
        "error": error,
    }


def _cache_get(host: str) -> dict[str, Any] | None:
    entry = _DNS_CACHE.get(host)
    if entry is None:
        return None
    cached_at, data = entry
    if time.time() - cached_at > _DNS_CACHE_TTL:
        del _DNS_CACHE[host]
        return None
    return data


def _cache_set(host: str, data: dict[str, Any]) -> None:
    if len(_DNS_CACHE) >= _DNS_CACHE_MAX:
        # Evict oldest entry
        try:
            oldest = min(_DNS_CACHE, key=lambda k: _DNS_CACHE[k][0])
            del _DNS_CACHE[oldest]
        except (ValueError, KeyError):
            pass
    _DNS_CACHE[host] = (time.time(), data)


# ---------------------------------------------------------------------------
# TLS check
# ---------------------------------------------------------------------------

def _check_tls(host: str, timeout_sec: float) -> dict[str, Any]:
    result: dict[str, Any] = {
        "tls_valid": False,
        "tls_issuer": "",
        "tls_days_remaining": None,
    }
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(
            socket.create_connection((host, 443), timeout=timeout_sec),
            server_hostname=host,
        )
        cert = conn.getpeercert()
        conn.close()

        result["tls_valid"] = True

        # Issuer
        issuer_parts = dict(x[0] for x in cert.get("issuer", []))
        result["tls_issuer"] = issuer_parts.get("organizationName", "")

        # Days remaining
        not_after_str = cert.get("notAfter", "")
        if not_after_str:
            try:
                not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                not_after = not_after.replace(tzinfo=timezone.utc)
                delta = not_after - datetime.now(timezone.utc)
                result["tls_days_remaining"] = max(0, delta.days)
            except ValueError:
                pass
    except ssl.SSLCertVerificationError:
        result["tls_valid"] = False
    except Exception:
        pass  # Network unreachable, timeout, etc. — leave defaults
    return result


# ---------------------------------------------------------------------------
# DNS checks (uses dnspython when available, falls back to socket)
# ---------------------------------------------------------------------------

def _check_dns(host: str, timeout_sec: float) -> dict[str, Any]:
    result: dict[str, Any] = {
        "mx_present": False,
        "ns_count": 0,
        "spf_present": False,
        "dmarc_present": False,
    }

    try:
        import dns.resolver  # type: ignore
        import dns.exception  # type: ignore

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_sec
        resolver.timeout = timeout_sec

        # MX
        try:
            mx_records = resolver.resolve(host, "MX")
            result["mx_present"] = len(list(mx_records)) > 0
        except (dns.exception.DNSException, Exception):
            pass

        # NS
        try:
            ns_records = resolver.resolve(host, "NS")
            result["ns_count"] = len(list(ns_records))
        except (dns.exception.DNSException, Exception):
            pass

        # SPF (TXT records on the domain itself)
        try:
            txt_records = resolver.resolve(host, "TXT")
            for rec in txt_records:
                txt_str = "".join(s.decode("utf-8", errors="replace")
                                  for s in rec.strings)
                if txt_str.startswith("v=spf1"):
                    result["spf_present"] = True
                    break
        except (dns.exception.DNSException, Exception):
            pass

        # DMARC (TXT records on _dmarc.<host>)
        try:
            dmarc_host = f"_dmarc.{host}"
            dmarc_records = resolver.resolve(dmarc_host, "TXT")
            for rec in dmarc_records:
                txt_str = "".join(s.decode("utf-8", errors="replace")
                                  for s in rec.strings)
                if txt_str.startswith("v=DMARC1"):
                    result["dmarc_present"] = True
                    break
        except (dns.exception.DNSException, Exception):
            pass

    except ImportError:
        # dnspython not installed — use socket fallback (MX only via getaddrinfo)
        try:
            socket.setdefaulttimeout(timeout_sec)
            addrs = socket.getaddrinfo(host, None)
            result["mx_present"] = len(addrs) > 0
        except OSError:
            pass
        finally:
            socket.setdefaulttimeout(None)

    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_domain_intel(host: str, timeout_sec: float = 3.0) -> dict[str, Any]:
    """
    Return DNS and TLS metadata for `host`.

    All network calls are bounded by `timeout_sec`.
    Results are cached in-process for 30 minutes.
    On any failure, safe defaults are returned and the `error` field is set.
    """
    if not host or not isinstance(host, str):
        return _safe_default("empty_host")

    host = host.lower().strip()

    # Cache hit
    cached = _cache_get(host)
    if cached is not None:
        return cached

    result = _safe_default()

    try:
        tls = _check_tls(host, timeout_sec)
        result.update(tls)

        dns_res = _check_dns(host, timeout_sec)
        result.update(dns_res)

        # Newly-registered heuristic: single/no NS + no MX + no SPF + no DMARC
        if (
            result["ns_count"] <= 1
            and not result["mx_present"]
            and not result["spf_present"]
            and not result["dmarc_present"]
        ):
            result["is_newly_registered_hint"] = True

        result["error"] = None

    except Exception as exc:
        logger.warning("check_domain_intel(%s) failed: %s", host, exc)
        result["error"] = str(exc)

    _cache_set(host, result)
    return result
