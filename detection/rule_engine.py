"""
detection/rule_engine.py
========================
Lexical and structural URL rule engine for QuishGuard.

Public API (unchanged):
    evaluate_rules(url, domain_info=None) -> dict

The returned dict contains:
    "rule_hits"   : list[str]   – active finding names
    "rule_points" : int         – total weighted score (capped at 100)
    "findings"    : list[str]   – alias for rule_hits (backward compat)
    "allowlisted" : bool
    "denylisted"  : bool
"""
from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
import unicodedata
from collections import Counter
from math import log2
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, parse_qs

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
_HERE = Path(__file__).resolve().parent

_ALLOWLIST_PATH = _HERE / "allowlist.json"
_DENYLIST_PATH  = _HERE / "denylist.json"
_OVERRIDES_PATH = _HERE / "rule_weights_override.json"

# ---------------------------------------------------------------------------
# Static sets and tuples
# ---------------------------------------------------------------------------
SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rb.gy", "short.link",
    "tiny.cc", "bl.ink", "shorte.st",
}

HIGH_RISK_TLDS: frozenset[str] = frozenset({
    "xyz", "top", "tk", "pw", "click", "gq", "cf", "ga", "ml",
    "work", "date", "racing", "win", "download", "stream",
    "review", "accountant", "trade", "webcam", "faith",
})

LURE_KEYWORDS: tuple[str, ...] = (
    "login", "verify", "update", "secure", "account",
    "signin", "confirm", "banking", "kyc", "wallet",
)

MALWARE_KEYWORDS: tuple[str, ...] = (
    "trojan", "malware", "ransomware", "keylogger", "dropper",
    "crack", "keygen", "payload", "virus-removal", "fake-antivirus",
    "warez", "nulled", "patch", "exploit", "backdoor", "rootkit",
)

RISKY_EXTENSIONS: frozenset[str] = frozenset({
    "exe", "msi", "scr", "bat", "cmd", "ps1", "vbs", "hta",
    "apk", "iso", "dmg", "zip", "rar", "7z", "cab", "jar",
    "deb", "rpm", "pif", "com", "cpl", "reg", "wsf",
})

CREDENTIAL_PATHS: frozenset[str] = frozenset({
    "/login", "/signin", "/verify", "/update", "/confirm",
    "/account", "/password", "/recover", "/reset-password",
    "/wp-login", "/admin-login", "/user/login", "/auth/login",
    "/portal/login", "/webmail", "/cpanel",
})

OPEN_REDIRECT_PARAMS: frozenset[str] = frozenset({
    "url", "redirect", "next", "goto", "return",
    "returnurl", "dest", "destination", "forward", "continue",
    "redirecturl", "redirect_uri", "callback",
})

# ---------------------------------------------------------------------------
# Rule weights (canonical)
# ---------------------------------------------------------------------------
RULE_WEIGHTS: dict[str, int] = {
    "malformed_numeric_host":   55,
    "numeric_host":             55,
    "missing_tld":              25,
    "unusual_tld":              20,
    "ip_literal_host":          35,
    "userinfo_at_symbol":       30,
    "non_standard_port":        20,
    "url_shortener":            25,
    "punycode_domain":          35,
    "mixed_script_domain":      35,
    "brand_lookalike":          35,
    "excessive_subdomains":     15,
    "lure_keywords":            15,
    "risky_extension":          40,
    "double_extension":         35,
    "malware_lure_keyword":     45,
    "credential_harvest_path":  20,
    "open_redirect_param":      30,
    "high_entropy_token":       25,
}

# ---------------------------------------------------------------------------
# File-backed lists with mtime caching
# ---------------------------------------------------------------------------
_allowlist_cache: tuple[float, set[str]] = (0.0, set())
_denylist_cache:  tuple[float, set[str]] = (0.0, set())


def _load_json_set(path: Path, cache: tuple[float, set[str]]) -> tuple[float, set[str]]:
    """Return (mtime, {registrable_domains}) re-reading only when file changed."""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return cache
    if mtime == cache[0]:
        return cache
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return (mtime, {str(d).strip().lower() for d in raw if d})
    except Exception as exc:
        logger.warning("Could not load %s: %s", path.name, exc)
        return cache


def _get_allowlist() -> set[str]:
    global _allowlist_cache
    _allowlist_cache = _load_json_set(_ALLOWLIST_PATH, _allowlist_cache)
    return _allowlist_cache[1]


def _get_denylist() -> set[str]:
    global _denylist_cache
    _denylist_cache = _load_json_set(_DENYLIST_PATH, _denylist_cache)
    return _denylist_cache[1]


def _load_weight_overrides() -> None:
    """Merge rule_weights_override.json into RULE_WEIGHTS once at import time."""
    if not _OVERRIDES_PATH.exists():
        return
    try:
        overrides = json.loads(_OVERRIDES_PATH.read_text(encoding="utf-8"))
        if isinstance(overrides, dict):
            for k, v in overrides.items():
                if isinstance(v, (int, float)) and v >= 0:
                    RULE_WEIGHTS[str(k)] = int(v)
    except Exception as exc:
        logger.warning("Could not apply rule_weights_override.json: %s", exc)


_load_weight_overrides()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_valid_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_malformed_numeric_host(host: str) -> bool:
    if not host or _is_valid_ip(host):
        return False
    cleaned = host.strip("[]").lower()
    if not (re.fullmatch(r"[0-9a-fx.]+", cleaned) and any(ch.isdigit() for ch in cleaned)):
        return False
    labels = cleaned.split(".")
    if all(lbl.isdigit() for lbl in labels):
        return True
    if cleaned.startswith("0x"):
        return True
    if any(lbl.startswith("0") and len(lbl) > 1 and lbl.isdigit() for lbl in labels):
        return True
    return False


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    n = len(s)
    return -sum((c / n) * log2(c / n) for c in freq.values())


def _unicode_script_family(char: str) -> str:
    """Return a rough script family for a character (latin, cyrillic, greek, cjk, arabic, etc.)."""
    try:
        name = unicodedata.name(char, "UNKNOWN").upper()
    except (ValueError, TypeError):
        return "UNKNOWN"
    for family in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW",
                   "CJK", "HIRAGANA", "KATAKANA", "HANGUL", "DEVANAGARI",
                   "THAI", "GEORGIAN", "ARMENIAN"):
        if family in name:
            return family
    return "OTHER"


# ---------------------------------------------------------------------------
# Individual detector functions (all private)
# ---------------------------------------------------------------------------

def _detect_unusual_tld(domain_info: dict[str, Any]) -> bool:
    suffix = str(domain_info.get("suffix", "") or "").strip().lower().lstrip(".")
    return bool(suffix) and suffix in HIGH_RISK_TLDS


def _detect_mixed_script(host: str) -> bool:
    # Only check alphabetic characters in each label
    for label in host.split("."):
        scripts: set[str] = set()
        for ch in label:
            if ch.isalpha():
                scripts.add(_unicode_script_family(ch))
        # Remove OTHER and UNKNOWN from the check to avoid false positives
        meaningful = {s for s in scripts if s not in ("OTHER", "UNKNOWN")}
        if len(meaningful) > 1:
            return True
    return False


def _detect_risky_extension(path: str) -> bool:
    lower = path.lower()
    # Check final segment
    segments = [s for s in lower.split("/") if s]
    if not segments:
        return False
    final = segments[-1]
    # Strip query string from final segment
    final = final.split("?")[0]
    parts = final.split(".")
    if len(parts) >= 2:
        if parts[-1] in RISKY_EXTENSIONS:
            return True
        # Penultimate extension (double-extension overlap handled separately)
        if len(parts) >= 3 and parts[-2] in RISKY_EXTENSIONS:
            return True
    return False


def _detect_double_extension(path: str) -> bool:
    lower = path.lower()
    segments = [s for s in lower.split("/") if s]
    if not segments:
        return False
    final = segments[-1].split("?")[0]
    # Match e.g. invoice.pdf.exe  setup.zip.js  document.docx.bat
    return bool(re.search(r"\.\w{2,4}\.\w{2,4}$", final))


def _detect_malware_lure_keyword(path_and_query: str) -> bool:
    lower = path_and_query.lower()
    return any(kw in lower for kw in MALWARE_KEYWORDS)


def _detect_credential_harvest_path(path: str) -> bool:
    _p = (path or "").lower()
    if "wp-login" in _p:
        return True
    lower = path.lower().rstrip("/")
    for cp in CREDENTIAL_PATHS:
        if lower == cp or lower.startswith(cp + "/") or lower.startswith(cp + "?"):
            return True
    return False


def _detect_open_redirect_param(query: str) -> bool:
    if not query:
        return False
    try:
        params = parse_qs(query, keep_blank_values=False)
    except Exception:
        return False
    for param in OPEN_REDIRECT_PARAMS:
        values = params.get(param, [])
        for v in values:
            if v.lower().startswith(("http://", "https://", "//")):
                return True
    return False


def _detect_high_entropy_token(path: str, query: str) -> bool:
    # Check all path segments and query values
    segments = [s for s in path.split("/") if s]
    for seg in segments:
        if len(seg) >= 20 and _shannon_entropy(seg) >= 3.8:
            return True
    if query:
        try:
            params = parse_qs(query, keep_blank_values=False)
        except Exception:
            params = {}
        for values in params.values():
            for v in values:
                if len(v) >= 20 and _shannon_entropy(v) >= 3.8:
                    return True
    return False


# ---------------------------------------------------------------------------
# Main evaluation function
# ---------------------------------------------------------------------------

def evaluate_rules(
    url: str,
    domain_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Evaluate all structural rules against `url`.

    Returns:
        rule_hits   : list[str]  – triggered rule names
        rule_points : int        – weighted score, capped at 100
        findings    : list[str]  – alias for rule_hits (backward compat)
        allowlisted : bool
        denylisted  : bool
    """
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    path_and_query = f"{path}?{query}".lower()
    info = domain_info or {}

    registrable = str(info.get("registered_domain", "") or "").strip().lower()

    # --- Allowlist / Denylist fast paths ---
    if registrable and registrable in _get_denylist():
        return {
            "rule_hits":   ["denylisted"],
            "rule_points": 100,
            "findings":    ["denylisted"],
            "allowlisted": False,
            "denylisted":  True,
        }

    if registrable and registrable in _get_allowlist():
        return {
            "rule_hits":   ["allowlisted"],
            "rule_points": 0,
            "findings":    ["allowlisted"],
            "allowlisted": True,
            "denylisted":  False,
        }

    hits: list[str] = []
    points = 0

    def add_hit(rule_name: str) -> None:
        nonlocal points
        if rule_name not in hits:
            hits.append(rule_name)
            points += RULE_WEIGHTS.get(rule_name, 15)

    # --- Host-level rules ---
    if _is_malformed_numeric_host(host):
        add_hit("malformed_numeric_host")
    elif _is_malformed_numeric_host(host):
        add_hit("numeric_host")

    suffix = str(info.get("suffix", "") or "").strip()
    if host and host != "localhost" and not _is_valid_ip(host) and not suffix:
        add_hit("missing_tld")

    if _detect_unusual_tld(info):
        add_hit("unusual_tld")

    if _is_valid_ip(host):
        add_hit("ip_literal_host")

    if "@" in parsed.netloc:
        add_hit("userinfo_at_symbol")

    port = parsed.port
    if port is not None and port not in (80, 443):
        add_hit("non_standard_port")

    if host in SHORTENERS:
        add_hit("url_shortener")

    if bool(info.get("is_punycode")) or "xn--" in host:
        add_hit("punycode_domain")

    if _detect_mixed_script(host):
        add_hit("mixed_script_domain")

    lookalike = info.get("lookalike") or {}
    if bool(lookalike.get("is_lookalike")):
        add_hit("brand_lookalike")

    subdomain_count = int(info.get("subdomain_count", 0) or 0)
    if subdomain_count >= 3:
        add_hit("excessive_subdomains")

    # --- Path/query rules ---
    if any(word in path_and_query for word in LURE_KEYWORDS):
        add_hit("lure_keywords")

    if _detect_risky_extension(path):
        add_hit("risky_extension")

    if _detect_double_extension(path):
        add_hit("double_extension")

    if _detect_malware_lure_keyword(path_and_query):
        add_hit("malware_lure_keyword")

    if _detect_credential_harvest_path(path):
        add_hit("credential_harvest_path")

    if _detect_open_redirect_param(query):
        add_hit("open_redirect_param")

    if _detect_high_entropy_token(path, query):
        add_hit("high_entropy_token")

    capped_points = min(points, 100)

    return {
        "rule_hits":   hits,
        "rule_points": capped_points,
        "findings":    hits,          # backward-compat alias
        "allowlisted": False,
        "denylisted":  False,
    }


# ---------------------------------------------------------------------------
# Standalone test / CLI
# ---------------------------------------------------------------------------

def run_tests() -> None:
    res = evaluate_rules("http://19.0.06", {"suffix": "", "subdomain_count": 2,
                                             "registered_domain": ""})
    assert "malformed_numeric_host" in res["rule_hits"], res
    assert res["rule_points"] >= 55, res

    res2 = evaluate_rules("https://cdn.example.com/setup.exe",
                          {"suffix": "com", "subdomain_count": 1,
                           "registered_domain": "example.com"})
    assert "risky_extension" in res2["rule_hits"], res2

    print("rule_engine run_tests: all passed")


if __name__ == "__main__":
    run_tests()
