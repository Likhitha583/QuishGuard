from __future__ import annotations

import ipaddress
import os
import re
import subprocess

from security.ip_intelligence import resolve_hostname


def _safe_public_host(host: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", host):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        addresses = resolve_hostname(host)
        if not addresses:
            return False
        return all(ipaddress.ip_address(a).is_global for a in addresses)
    return address.is_global


def ping_host(host: str, timeout_sec: float = 2.0, attempts: int = 1) -> dict:
    if not host:
        return {"status": "Error", "target": host, "reachable": False, "packets_sent": 0,
                "packets_received": 0, "packet_loss": None, "response_time_ms": None, "error": "empty_host"}
    host = host.strip("[]").lower()
    if not _safe_public_host(host):
        return {"status": "Unsupported", "target": host, "reachable": False, "packets_sent": 0,
                "packets_received": 0, "packet_loss": None, "response_time_ms": None,
                "error": "private_or_unvalidated_host"}

    count = max(1, min(attempts, 2))
    if os.name == "nt":
        command = ["ping", "-n", str(count), "-w", str(max(200, int(timeout_sec * 1000))), host]
    else:
        command = ["ping", "-c", str(count), "-W", str(max(1, int(timeout_sec))), host]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout_sec + 1,
                                   stdin=subprocess.DEVNULL, check=False)
        reachable = completed.returncode == 0
        response_time_ms = None
        if reachable:
            match = re.search(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", completed.stdout, re.I)
            if match:
                response_time_ms = float(match.group(1))
        received = count if reachable else 0
        return {"status": "Reachable" if reachable else "No response", "target": host,
                "reachable": reachable, "packets_sent": count, "packets_received": received,
                "packet_loss": round((count - received) * 100.0 / count, 1),
                "response_time_ms": response_time_ms, "error": None if reachable else "No ping reply"}
    except subprocess.TimeoutExpired:
        return {"status": "Timed out", "target": host, "reachable": False, "packets_sent": count,
                "packets_received": 0, "packet_loss": 100.0, "response_time_ms": None, "error": "ping_timeout"}
    except FileNotFoundError:
        return {"status": "Unsupported", "target": host, "reachable": False, "packets_sent": 0,
                "packets_received": 0, "packet_loss": None, "response_time_ms": None, "error": "ping_not_found"}
    except Exception as exc:
        return {"status": "Error", "target": host, "reachable": False, "packets_sent": 0,
                "packets_received": 0, "packet_loss": None, "response_time_ms": None, "error": type(exc).__name__}
