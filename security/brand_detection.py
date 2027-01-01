from __future__ import annotations

import json
import unicodedata
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import tldextract


BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "google": ("google.com",),
    "microsoft": ("microsoft.com",),
    "apple": ("apple.com",),
    "amazon": ("amazon.com",),
    "netflix": ("netflix.com",),
    "instagram": ("instagram.com",),
    "paytm": ("paytm.com",),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "sbi": ("sbi.co.in",),
}

_CONFIG_PATH = Path(__file__).resolve().parent / "brand_domains.json"


@lru_cache(maxsize=1)
def _load_brands() -> dict[str, tuple[str, ...]]:
    try:
        raw = json.loads(_CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {str(k).lower(): tuple(str(v).lower() for v in values if v)
                    for k, values in raw.items() if isinstance(values, list)}
    except (OSError, json.JSONDecodeError):
        pass
    return BRAND_DOMAINS


def _normalize(label: str) -> str:
    text = unicodedata.normalize("NFKC", label).lower()
    return text.encode("idna").decode("ascii").replace("xn--", "")


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def analyze_brand(url: str) -> dict:
    try:
        host = unicodedata.normalize("NFKC", urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    extractor = tldextract.TLDExtract(suffix_list_urls=None)
    ext = extractor(host)
    registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host
    normalized_host = _normalize(host)
    punycode = any(label.startswith("xn--") for label in host.split("."))
    unicode_labels = any(ord(char) > 127 for char in host)
    similarity_indicators: list[str] = []
    brands = _load_brands()
    matches: list[dict] = []

    for brand, legitimate_domains in brands.items():
        if registered in legitimate_domains:
            return {"available": bool(host), "hostname": host, "impersonation": False,
                    "matched_brand": "", "legitimate_domain": registered,
                    "matches": [], "suspicious": False, "explanation": "No impersonation; known legitimate domain."}

        substitution = brand.translate(str.maketrans({"a": "@", "o": "0", "i": "1", "l": "1", "e": "3", "s": "5"}))
        candidates = {ext.domain.lower(), substitution}
        distance = min((_levenshtein(ext.domain.lower(), brand) for _ in (0,)), default=99)
        contains_extra = brand in ext.domain.lower() and ext.domain.lower() != brand
        substitution_match = brand != ext.domain.lower() and ext.domain.lower() in (
            brand.replace("a", "@").replace("o", "0").replace("i", "1").replace("l", "1").replace("e", "3").replace("s", "5"),
            brand.replace("o", "0").replace("i", "1").replace("l", "1").replace("e", "3").replace("s", "5"),
        )
        typo = 0 < distance <= 2
        suspicious = typo or substitution_match or contains_extra or ext.subdomain.startswith(tuple(legitimate_domains))
        if suspicious:
            if typo:
                similarity_indicators.append("edit_distance")
            if substitution_match:
                similarity_indicators.append("character_substitution")
            if contains_extra:
                similarity_indicators.append("extra_brand_or_subdomain_words")
            matches.append({
                "brand": brand,
                "legitimate_domains": list(legitimate_domains),
                "registered_domain": registered,
                "reasons": [
                    reason for reason, enabled in (
                        ("edit_distance", typo),
                        ("character_substitution", substitution_match),
                        ("brand_extra_words", contains_extra),
                    ) if enabled
                ],
            })

    if matches:
        return {"available": True, "hostname": host, "impersonation": True,
                "matched_brand": matches[0]["brand"], "legitimate_domain": matches[0]["legitimate_domains"][0],
                "matches": matches, "suspicious": True,
                "scanned_domain": registered, "similarity_indicators": similarity_indicators,
                "punycode": punycode, "unicode": unicode_labels,
                "explanation": f"Domain may impersonate {matches[0]['brand']}; it is not a configured legitimate domain."}
    return {"available": bool(host), "hostname": host, "impersonation": False,
            "matched_brand": "", "legitimate_domain": "",
            "matches": [], "suspicious": False,
            "explanation": "No strong brand impersonation pattern detected.",
            "normalized_host": normalized_host}
