"""
detection/threat_intelligence.py
=================================
Multi-source threat intelligence adapter with per-provider circuit breakers,
TTL-based in-process caching, and explicit freshness reporting.

Public API (signature unchanged):
    check_url(url, cache=None, ttl_sec=3600.0, now=None) -> dict

New key in return dict:
    freshness : "live_hit" | "cached" | "clean" | "degraded" | "mocked"

Existing keys preserved:
    malicious_hit, cache_hit, virustotal, webrisk, status
"""
from __future__ import annotations

import base64
import dataclasses
import logging
import os
import sys
import time
from typing import Any

import requests
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Circuit breaker
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class _CircuitState:
    failures: int = 0
    open_until: float = 0.0
    threshold: int = 3
    cooldown_sec: float = 60.0

    def is_open(self, now: float) -> bool:
        return now < self.open_until

    def record_success(self) -> None:
        self.failures = 0
        self.open_until = 0.0

    def record_failure(self, now: float) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            self.open_until = now + self.cooldown_sec
            logger.warning("Circuit open for provider until %.0f", self.open_until)


_CIRCUITS: dict[str, _CircuitState] = {
    "virustotal": _CircuitState(),
    "webrisk":    _CircuitState(),
}

# ---------------------------------------------------------------------------
# Cache helpers (unchanged public interface)
# ---------------------------------------------------------------------------

def build_vt_url_id(url: str) -> str:
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def read_cache(
    cache: dict[str, dict[str, object]],
    key: str,
    now: float,
    ttl_sec: float,
) -> dict[str, object] | None:
    entry = cache.get(key)
    if entry is None:
        return None
    cached_at = float(entry.get("cached_at", 0.0))
    if now - cached_at > ttl_sec:
        return None
    data = entry.get("data")
    return dict(data) if isinstance(data, dict) else None


def write_cache(
    cache: dict[str, dict[str, object]],
    key: str,
    payload: dict[str, object],
    now: float,
) -> None:
    cache[key] = {"cached_at": now, "data": dict(payload)}

# ---------------------------------------------------------------------------
# Provider query functions
# ---------------------------------------------------------------------------

def query_virustotal(
    url: str, api_key: str, timeout_sec: float = 6.0
) -> dict[str, object]:
    circuit = _CIRCUITS["virustotal"]
    now = time.time()

    if not api_key:
        return {
            "provider": "virustotal", "status": "skipped",
            "malicious": 0, "suspicious": 0,
        }

    if circuit.is_open(now):
        return {
            "provider": "virustotal", "status": "degraded",
            "malicious": 0, "suspicious": 0, "error": "circuit_open",
        }

    url_id = build_vt_url_id(url)
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}
    try:
        resp = requests.get(endpoint, headers=headers, timeout=timeout_sec)
        circuit.record_success()
    except requests.RequestException as exc:
        circuit.record_failure(time.time())
        return {
            "provider": "virustotal", "status": "degraded",
            "error": str(exc), "malicious": 0, "suspicious": 0,
        }

    if resp.status_code == 429:
        circuit.record_failure(time.time())
        return {
            "provider": "virustotal", "status": "rate_limited",
            "malicious": 0, "suspicious": 0,
        }
    if resp.status_code != 200:
        circuit.record_failure(time.time())
        return {
            "provider": "virustotal", "status": "degraded",
            "http_status": resp.status_code, "malicious": 0, "suspicious": 0,
        }

    payload = resp.json()
    stats = (
        payload.get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    circuit.record_success()
    return {
        "provider": "virustotal",
        "status": "ok",
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
    }


def query_webrisk(
    url: str, api_key: str, timeout_sec: float = 6.0
) -> dict[str, object]:
    circuit = _CIRCUITS["webrisk"]
    now = time.time()

    if not api_key:
        return {
            "provider": "webrisk", "status": "skipped", "threat_types": [],
        }

    if circuit.is_open(now):
        return {
            "provider": "webrisk", "status": "degraded",
            "threat_types": [], "error": "circuit_open",
        }

    endpoint = "https://webrisk.googleapis.com/v1/uris:search"
    params = [
        ("key", api_key),
        ("uri", url),
        ("threatTypes", "MALWARE"),
        ("threatTypes", "SOCIAL_ENGINEERING"),
        ("threatTypes", "UNWANTED_SOFTWARE"),
    ]
    try:
        resp = requests.get(endpoint, params=params, timeout=timeout_sec)
        circuit.record_success()
    except requests.RequestException as exc:
        circuit.record_failure(time.time())
        return {
            "provider": "webrisk", "status": "degraded",
            "error": str(exc), "threat_types": [],
        }

    if resp.status_code == 429:
        circuit.record_failure(time.time())
        return {
            "provider": "webrisk", "status": "rate_limited", "threat_types": [],
        }
    if resp.status_code != 200:
        circuit.record_failure(time.time())
        return {
            "provider": "webrisk", "status": "degraded",
            "http_status": resp.status_code, "threat_types": [],
        }

    threat = resp.json().get("threat", {})
    circuit.record_success()
    return {
        "provider": "webrisk",
        "status": "ok",
        "threat_types": list(threat.get("threatTypes", [])),
    }

# ---------------------------------------------------------------------------
# Public check_url (signature unchanged; freshness key added)
# ---------------------------------------------------------------------------

def check_url(
    url: str,
    cache: dict[str, dict[str, object]] | None = None,
    ttl_sec: float = 3600.0,
    now: float | None = None,
) -> dict[str, object]:
    current_time = time.time() if now is None else now
    active_cache: dict[str, dict[str, object]] = cache if cache is not None else {}

    # --- Check in-process cache first ---
    cached = read_cache(active_cache, url, current_time, ttl_sec)
    if cached is not None:
        return {**cached, "cache_hit": True, "freshness": "cached"}

    # --- Live query ---
    vt_key = os.getenv("VT_API_KEY", "").strip()
    wr_key = os.getenv("WEBRISK_API_KEY", "").strip()
    vt_res = query_virustotal(url, vt_key)
    wr_res = query_webrisk(url, wr_key)

    malicious_hit = (
        int(vt_res.get("malicious", 0)) >= 2
        or len(list(wr_res.get("threat_types", []))) > 0
    )

    statuses = {str(vt_res.get("status")), str(wr_res.get("status"))}
    all_skipped = statuses == {"skipped"}
    if "ok" in statuses:
        summary_status = "ok"
    elif "rate_limited" in statuses:
        summary_status = "rate_limited"
    elif all_skipped:
        summary_status = "no_keys"
    else:
        summary_status = "degraded"

    # Determine freshness
    # "no_keys" gets its own freshness value so the UI badge can distinguish
    # it from a genuine provider error/rate-limit ("degraded").
    if summary_status == "no_keys":
        freshness = "no_keys"
    elif summary_status in ("degraded", "rate_limited"):
        freshness = "degraded"
    elif malicious_hit:
        freshness = "live_hit"
    else:
        freshness = "clean"

    result: dict[str, object] = {
        "status": summary_status,
        "malicious_hit": malicious_hit,
        "virustotal": vt_res,
        "webrisk": wr_res,
        "cache_hit": False,
        "freshness": freshness,
    }
    write_cache(active_cache, url, result, current_time)
    return result


# ---------------------------------------------------------------------------
# Standalone test / CLI
# ---------------------------------------------------------------------------

def run_tests() -> dict[str, int]:
    passed = 0
    failed = 0

    vt_id = build_vt_url_id("https://example.com")
    if "=" not in vt_id and len(vt_id) > 0:
        passed += 1
    else:
        failed += 1

    cache: dict[str, dict[str, object]] = {}
    write_cache(cache, "https://a.test", {"status": "ok"}, 100.0)
    hit = read_cache(cache, "https://a.test", 150.0, 3600.0)
    expired = read_cache(cache, "https://a.test", 4000.0, 3600.0)
    if hit == {"status": "ok"} and expired is None:
        passed += 1
    else:
        failed += 1

    # Circuit breaker: open state skips requests
    state = _CircuitState(failures=3)
    state.record_failure(1000.0)
    if state.is_open(1010.0) and not state.is_open(1000.0 + 61.0):
        passed += 1
    else:
        failed += 1

    print(f"threat_intelligence tests: {passed} passed, {failed} failed")
    return {"passed": passed, "failed": failed}


def run_cli(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "test":
        run_tests()
        return
    print(check_url(args[0]))
