from __future__ import annotations

import json
import unicodedata
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import tldextract


_CONFIG_PATH = Path(__file__).resolve().parent / "brand_domains.json"
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=None)
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "к": "k", "м": "m", "т": "t",
    "в": "b", "н": "h", "г": "r", "α": "a", "ο": "o", "ρ": "p",
    "ε": "e", "ι": "i", "κ": "k", "μ": "m", "ν": "v", "τ": "t",
    "χ": "x", "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t",
})
_LURE_WORDS = {
    "account", "accounts", "auth", "billing", "confirm", "help", "login",
    "logon", "recover", "security", "secure", "signin", "support", "update",
    "verification", "verify",
}


@lru_cache(maxsize=1)
def _load_brands() -> dict[str, tuple[str, ...]]:
    raw = json.loads(_CONFIG_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Brand database must be a JSON object.")

    brands: dict[str, tuple[str, ...]] = {}
    for name, domains in raw.items():
        if not isinstance(name, str) or not isinstance(domains, list):
            raise ValueError("Each brand must map to a list of legitimate domains.")
        cleaned = tuple(
            domain.strip().lower().rstrip(".")
            for domain in domains
            if isinstance(domain, str) and domain.strip()
        )
        if cleaned:
            brands[name.strip().lower()] = cleaned
    return brands


BRAND_DOMAINS = _load_brands()


def _ascii_hostname(host: str) -> str:
    return host.rstrip(".").encode("idna").decode("ascii").lower()


def _unicode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except UnicodeError:
            return label
    return label


def _skeleton(label: str) -> str:
    decomposed = unicodedata.normalize("NFKD", _unicode_label(label).lower())
    without_marks = "".join(char for char in decomposed if not unicodedata.combining(char))
    mapped = without_marks.translate(_CONFUSABLES)
    return "".join(char for char in mapped if char.isalnum())


def _levenshtein(left: str, right: str) -> int:
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, 1):
        current = [row]
        for column, right_char in enumerate(right, 1):
            current.append(min(
                current[-1] + 1,
                previous[column] + 1,
                previous[column - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


def _legitimate_domain(domain: str) -> str:
    try:
        return _ascii_hostname(domain)
    except UnicodeError:
        return domain.lower().rstrip(".")


def _brand_aliases(brands: dict[str, tuple[str, ...]]) -> list[tuple[str, str, str]]:
    aliases: list[tuple[str, str, str]] = []
    for brand, domains in brands.items():
        for domain in domains:
            ascii_domain = _legitimate_domain(domain)
            extracted = _EXTRACT(ascii_domain)
            label = extracted.domain or ascii_domain.split(".", 1)[0]
            aliases.append((brand, _skeleton(label), ascii_domain))
        aliases.append((brand, _skeleton(brand), domains[0]))
    return aliases


def _match_label(
    label: str,
    brands: dict[str, tuple[str, ...]],
    registered_domain: str = "",
) -> list[dict]:
    candidate_ascii = label.lower()
    candidate_skeleton = _skeleton(candidate_ascii)
    candidate_tokens = [
        token for token in unicodedata.normalize("NFKD", _unicode_label(candidate_ascii).lower()).split("-")
        if token
    ]
    registered_ascii = _legitimate_domain(registered_domain) if registered_domain else ""
    aliases = _brand_aliases(brands)

    if registered_ascii and any(
        registered_ascii in domains for domains in brands.values()
    ):
        return []

    # Only an exact configured legitimate registered domain is exempt. A brand
    # name in a URL path or in an unrelated registrable domain is not enough.
    results: dict[str, dict] = {}
    for brand, alias, reference_domain in aliases:
        if not alias:
            continue
        reasons: list[str] = []
        normalized_candidate = candidate_skeleton
        distance = _levenshtein(normalized_candidate, alias)
        max_distance = 2 if len(alias) >= 8 else (1 if len(alias) >= 5 else 0)

        if normalized_candidate == alias:
            if candidate_ascii == alias:
                reasons.append("brand_name_on_unrecognized_domain")
            else:
                reasons.append("character_substitution")
                if any(ord(char) > 127 for char in _unicode_label(candidate_ascii)):
                    reasons.append("idn_homograph")
        elif candidate_ascii.replace("-", "") == alias:
            reasons.append("hyphenated_brand")
        elif (
            alias in candidate_tokens
            and any(token in _LURE_WORDS for token in candidate_tokens)
        ):
            reasons.extend(("suspicious_brand_keyword",))
            if "-" in candidate_ascii:
                reasons.append("hyphenated_brand")
        elif any(
            normalized_candidate in (alias + lure, lure + alias)
            for lure in _LURE_WORDS
        ):
            reasons.append("suspicious_brand_keyword")
        elif max_distance and distance <= max_distance:
            length_ratio = min(len(normalized_candidate), len(alias)) / max(
                len(normalized_candidate), len(alias), 1
            )
            if length_ratio >= 0.72:
                reasons.append("edit_distance")
                if candidate_ascii != normalized_candidate:
                    reasons.append("character_substitution")

        if not reasons:
            continue
        confidence = max(0, round(50 + (1 - distance / max(len(alias), 1)) * 45))
        if "character_substitution" in reasons:
            confidence = max(confidence, 94)
        if "hyphenated_brand" in reasons or "suspicious_brand_keyword" in reasons:
            confidence = max(confidence, 93)
        if "brand_name_on_unrecognized_domain" in reasons:
            confidence = 96
        if "idn_homograph" in reasons:
            confidence = 98

        previous = results.get(brand)
        if previous is None or confidence > previous["confidence"]:
            results[brand] = {
                "brand": brand,
                "legitimate_domains": list(brands[brand]),
                "legitimate_domain": reference_domain,
                "registered_domain": registered_ascii,
                "reasons": reasons,
                "confidence": confidence,
                "similarity": round(1 - distance / max(len(alias), 1), 3),
            }
    return sorted(results.values(), key=lambda match: match["confidence"], reverse=True)


def compute_brand_similarity(
    domain: str,
    watchlist: tuple[str, ...] | None = None,
    registered_domain: str = "",
) -> dict[str, object]:
    brands = _load_brands() if watchlist is None else {
        brand.lower(): (f"{brand.lower()}.com",) for brand in watchlist
    }
    matches = _match_label(domain, brands, registered_domain)
    if not matches:
        return {"matched_brand": "", "similarity": 0.0, "is_lookalike": False}
    best = matches[0]
    return {
        "matched_brand": best["brand"],
        "similarity": best["similarity"],
        "is_lookalike": True,
    }


def analyze_brand(url: str) -> dict:
    try:
        host = (urlsplit(url).hostname or "").rstrip(".").lower()
        ascii_host = _ascii_hostname(host) if host else ""
    except (UnicodeError, ValueError):
        host = ""
        ascii_host = ""

    if not ascii_host:
        return {
            "available": False, "hostname": host, "impersonation": False,
            "matched_brand": "", "legitimate_domain": "", "matches": [],
            "suspicious": False, "similarity_indicators": [],
            "explanation": "No strong impersonation match.",
        }

    ext = _EXTRACT(ascii_host)
    registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ascii_host
    subdomain_labels = (ext.subdomain or "").split(".") if ext.subdomain else []
    brands = _load_brands()
    matches = _match_label(ext.domain, brands, registered)

    # Catch a fake host such as paypal.com.attacker.example by comparing the
    # subdomain labels to configured brand domains, not the URL's path.
    trusted_registered_domain = any(
        _legitimate_domain(registered) in domains for domains in brands.values()
    )
    if not trusted_registered_domain:
        for brand, domains in brands.items():
            labels_to_match = {_skeleton(brand)}
            labels_to_match.update(
                _skeleton(_EXTRACT(domain).domain)
                for domain in domains
                if _EXTRACT(domain).domain
            )
            subdomain_similarity = next(
                (
                    match
                    for label in subdomain_labels
                    for match in _match_label(label, {brand: domains})
                ),
                None,
            )
            for domain in domains:
                labels = domain.split(".")
                embeds_full_domain = any(
                    subdomain_labels[index:index + len(labels)] == labels
                    for index in range(len(subdomain_labels) - len(labels) + 1)
                )
                embeds_brand_label = any(
                    len(label) >= 4 and _skeleton(label) in labels_to_match
                    for label in subdomain_labels
                )
                if embeds_full_domain or embeds_brand_label or subdomain_similarity:
                    if not any(match["brand"] == brand for match in matches):
                        reasons = ["misleading_subdomain"]
                        if subdomain_similarity:
                            reasons.extend(subdomain_similarity["reasons"])
                        matches.append({
                            "brand": brand,
                            "legitimate_domains": list(domains),
                            "legitimate_domain": (
                                subdomain_similarity["legitimate_domain"]
                                if subdomain_similarity else domain
                            ),
                            "registered_domain": registered,
                            "reasons": list(dict.fromkeys(reasons)),
                            "confidence": (
                                98 if embeds_full_domain else
                                max(95, subdomain_similarity["confidence"])
                                if subdomain_similarity else 94
                            ),
                            "similarity": (
                                subdomain_similarity["similarity"]
                                if subdomain_similarity else 1.0
                            ),
                        })

    matches.sort(key=lambda match: match["confidence"], reverse=True)
    punycode = any(label.startswith("xn--") for label in ascii_host.split("."))
    unicode_labels = any(ord(char) > 127 for char in host)
    if not matches:
        return {
            "available": True, "hostname": host, "normalized_host": ascii_host,
            "impersonation": False, "matched_brand": "",
            "legitimate_domain": "", "matches": [], "suspicious": False,
            "scanned_domain": registered, "similarity_indicators": [],
            "punycode": punycode, "unicode": unicode_labels,
            "confidence": None,
            "explanation": "No strong impersonation match.",
        }

    best = matches[0]
    indicators = list(dict.fromkeys(
        reason for match in matches for reason in match["reasons"]
    ))
    reason_text = ", ".join(indicators)
    return {
        "available": True, "hostname": host, "normalized_host": ascii_host,
        "impersonation": True, "matched_brand": best["brand"],
        "legitimate_domain": best["legitimate_domain"], "matches": matches,
        "suspicious": True, "scanned_domain": registered,
        "similarity_indicators": indicators,
        "similarity_reason": reason_text, "confidence": best["confidence"],
        "punycode": punycode, "unicode": unicode_labels,
        "explanation": (
            f"The registered domain may impersonate {best['brand']} "
            f"({reason_text}); it is not a configured legitimate domain."
        ),
    }
