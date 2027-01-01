from __future__ import annotations

import socket
import time

try:
    import dns.exception
    import dns.resolver
except ImportError:
    dns = None


def analyze_dns(hostname: str, timeout_sec: float = 3.0) -> dict:
    if not hostname:
        return {"available": False, "resolved": False, "a": [], "aaaa": [], "mx": [], "ns": [], "errors": ["empty_host"]}

    result = {"available": True, "resolved": False, "a": [], "aaaa": [], "mx": [], "ns": [], "lookup_duration_ms": None, "errors": []}
    started = time.monotonic()
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout_sec
        resolver.lifetime = timeout_sec
        for record_type, key in (("A", "a"), ("AAAA", "aaaa"), ("MX", "mx"), ("NS", "ns")):
            try:
                answers = resolver.resolve(hostname, record_type)
                values = []
                for answer in answers:
                    text = str(answer).strip()
                    if record_type == "MX":
                        text = text.split(None, 1)[-1].rstrip(".")
                    elif record_type == "NS":
                        text = text.rstrip(".")
                    values.append(text)
                result[key] = sorted(set(values))
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException) as exc:
                result["errors"].append(f"{record_type}: {type(exc).__name__}")
        result["resolved"] = bool(result["a"] or result["aaaa"])
        if not result["a"] and not result["aaaa"]:
            result["errors"].append("No A or AAAA record")
    except ImportError:
        try:
            infos = socket.getaddrinfo(hostname, None)
            result["a"] = sorted({i[4][0] for i in infos if ":" not in i[4][0]})
            result["aaaa"] = sorted({i[4][0] for i in infos if ":" in i[4][0]})
            result["resolved"] = bool(result["a"] or result["aaaa"])
        except OSError as exc:
            result["errors"].append(f"DNS: {type(exc).__name__}")
    result["lookup_duration_ms"] = round((time.monotonic() - started) * 1000, 1)
    return result
