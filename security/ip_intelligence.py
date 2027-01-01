from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

load_dotenv()


def _ip_type(ip_text: str) -> str:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_reserved:
        return "reserved"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    return "public"


def resolve_hostname(hostname: str, timeout_sec: float = 3.0) -> list[str]:
    if not hostname:
        return []
    try:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout_sec)
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        finally:
            socket.setdefaulttimeout(old)
    except OSError:
        return []
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0]).split("%")[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def analyze_ip_intelligence(url: str, timeout_sec: float = 4.0,
                            resolved_addresses: list[str] | None = None) -> dict:
    try:
        hostname = (urlsplit(url).hostname or "").strip("[]").lower()
    except ValueError:
        hostname = ""

    ip_addresses: list[str] = []
    direct_ip = False
    try:
        ipaddress.ip_address(hostname)
        ip_addresses = [hostname]
        direct_ip = True
    except ValueError:
        ip_addresses = list(resolved_addresses or resolve_hostname(hostname, timeout_sec))

    types = sorted({_ip_type(address) for address in ip_addresses})
    ip_type = types[0] if len(types) == 1 else ("mixed" if types else "unknown")
    provider_results: list[dict] = []
    errors: list[str] = []
    malicious = False
    reputation = "unknown"

    vt_key = os.getenv("VT_API_KEY", "").strip()
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    if vt_key:
        for address in ip_addresses:
            if _ip_type(address) not in ("public",):
                continue
            try:
                resp = requests.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{address}",
                    headers={"x-apikey": vt_key},
                    timeout=timeout_sec,
                )
                if resp.status_code == 200:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    item = {"provider": "virustotal", "ip": address, "status": "ok",
                            "malicious": int(stats.get("malicious", 0)),
                            "suspicious": int(stats.get("suspicious", 0))}
                    provider_results.append(item)
                    if item["malicious"] > 0:
                        malicious = True
                        reputation = "malicious"
                elif resp.status_code in (401, 403):
                    errors.append("virustotal authentication unavailable")
                elif resp.status_code == 429:
                    errors.append("virustotal rate limited")
                else:
                    errors.append(f"virustotal http {resp.status_code}")
            except requests.RequestException as exc:
                errors.append(f"virustotal error: {type(exc).__name__}")

    if abuse_key:
        for address in ip_addresses:
            if _ip_type(address) not in ("public",):
                continue
            try:
                resp = requests.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": abuse_key, "Accept": "application/json"},
                    params={"ipAddress": address, "maxAgeInDays": 90},
                    timeout=timeout_sec,
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    reports = int(data.get("totalReports", 0))
                    score = int(data.get("abuseConfidenceScore", 0))
                    item = {"provider": "abuseipdb", "ip": address, "status": "ok",
                            "abuse_reports": reports, "abuse_confidence_score": score}
                    provider_results.append(item)
                    if score >= 70:
                        malicious = True
                        reputation = "malicious"
                elif resp.status_code in (401, 403):
                    errors.append("abuseipdb authentication unavailable")
                elif resp.status_code == 429:
                    errors.append("abuseipdb rate limited")
                else:
                    errors.append(f"abuseipdb http {resp.status_code}")
            except requests.RequestException as exc:
                errors.append(f"abuseipdb error: {type(exc).__name__}")

    if provider_results and reputation == "unknown" and not malicious:
        reputation = "clean" if all(p.get("status") == "ok" for p in provider_results) else "unknown"
    if not ip_addresses:
        errors.append("DNS resolution unavailable")
    lookup_status = "not_checked"
    if vt_key or abuse_key:
        lookup_status = "lookup_completed" if provider_results else "unavailable"

    return {
        "available": bool(hostname),
        "hostname": hostname,
        "direct_ip": direct_ip,
        "ip_addresses": ip_addresses,
        "ip_type": ip_type,
        "reputation": reputation,
        "malicious": malicious,
        "provider_results": provider_results,
        "errors": errors,
        "lookup_status": lookup_status,
        "detected_ip": ip_addresses[0] if ip_addresses else None,
        "abuse_reports": next((p.get("abuse_reports") for p in provider_results if "abuse_reports" in p), None),
    }
