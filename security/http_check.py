from __future__ import annotations

import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit

import requests


def is_safe_public_hostname(host: str, timeout_sec: float = 3.0) -> bool:
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        return address.is_global
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addresses = [str(info[4][0]).split("%")[0] for info in infos]
    if not addresses:
        return False
    try:
        return all(ipaddress.ip_address(address).is_global for address in addresses)
    except ValueError:
        return False


def check_http(url: str, timeout_sec: float = 4.0, max_redirects: int = 3) -> dict:
    result = {"available": False, "success": False, "status_code": None,
              "response_time_ms": None, "redirects": [], "redirect_count": 0,
              "final_url": url, "error": None}
    current = url
    for hop in range(max_redirects + 1):
        try:
            parsed = urlsplit(current)
        except ValueError as exc:
            result["error"] = f"invalid_url: {type(exc).__name__}"
            return result
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            result["error"] = "unsupported_url"
            return result
        if not is_safe_public_hostname(parsed.hostname):
            result["error"] = "unsafe_or_unresolved_destination"
            return result
        start = time.monotonic()
        try:
            response = requests.get(
                current,
                allow_redirects=False,
                timeout=timeout_sec,
                stream=True,
                headers={"User-Agent": "QuishGuard/1.0"},
            )
            response_time = round((time.monotonic() - start) * 1000, 1)
            result["response_time_ms"] = response_time
            result["status_code"] = int(response.status_code)
            result["available"] = True
            result["success"] = 200 <= response.status_code < 400
            result["final_url"] = current
            response.close()
        except requests.Timeout:
            result["error"] = "timeout"
            return result
        except requests.RequestException as exc:
            result["error"] = f"connection_error: {type(exc).__name__}"
            return result

        location = response.headers.get("Location")
        if response.status_code not in (301, 302, 303, 307, 308) or not location:
            return result
        if hop >= max_redirects:
            result["error"] = "redirect_limit_reached"
            return result
        next_url = urljoin(current, location)
        result["redirects"].append(next_url)
        result["redirect_count"] = len(result["redirects"])
        current = next_url
    return result
