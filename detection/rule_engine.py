from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit


SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
}

LURE_KEYWORDS: tuple[str, ...] = (
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "signin",
    "confirm",
    "banking",
    "kyc",
    "wallet",
)

RULE_WEIGHTS: dict[str, int] = {
    "malformed_numeric_host": 55,
    "missing_tld": 25,
    "ip_literal_host": 35,
    "userinfo_at_symbol": 30,
    "non_standard_port": 20,
    "url_shortener": 25,
    "punycode_domain": 35,
    "brand_lookalike": 35,
    "excessive_subdomains": 15,
    "lure_keywords": 15,
}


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
    if re.fullmatch(r"[0-9a-fx.]+", cleaned) and any(ch.isdigit() for ch in cleaned):
        labels = cleaned.split(".")
        if all(lbl.isdigit() for lbl in labels):
            return True
        if cleaned.startswith("0x"):
            return True
        if any(lbl.startswith("0") and len(lbl) > 1 and lbl.isdigit() for lbl in labels):
            return True
    return False


def evaluate_rules(
    url: str,
    domain_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    info = domain_info or {}

    hits: list[str] = []
    points = 0

    def add_hit(rule_name: str) -> None:
        nonlocal points
        if rule_name not in hits:
            hits.append(rule_name)
            points += RULE_WEIGHTS.get(rule_name, 15)

    if _is_malformed_numeric_host(host):
        add_hit("malformed_numeric_host")

    suffix = str(info.get("suffix", "") or "").strip()
    if host and host != "localhost" and not _is_valid_ip(host) and not suffix:
        add_hit("missing_tld")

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

    lookalike = info.get("lookalike") or {}
    if bool(lookalike.get("is_lookalike")):
        add_hit("brand_lookalike")

    subdomain_count = int(info.get("subdomain_count", 0) or 0)
    if subdomain_count >= 3:
        add_hit("excessive_subdomains")

    if any(word in path_and_query for word in LURE_KEYWORDS):
        add_hit("lure_keywords")

    return {
        "rule_hits": hits,
        "rule_points": min(points, 100),
    }


def run_tests() -> None:
    res = evaluate_rules("http://19.0.06", {"suffix": "", "subdomain_count": 2})
    assert "malformed_numeric_host" in res["rule_hits"]
    assert res["rule_points"] >= 55
    print("1/1 passed")


if __name__ == "__main__":
    run_tests()