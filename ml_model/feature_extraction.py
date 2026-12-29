
from urllib.parse import urlparse
import ipaddress
import re


FEATURE_COLUMNS = [
    "url_length",
    "domain_length",
    "path_length",
    "path_depth",
    "query_length",
    "query_count",
    "fragment_length",
    "dots",
    "at",
    "equals",
    "slashes",
    "hyphens",
    "colons",
    "question_marks",
    "digits",
    "underscore",
    "percent",
    "uppercase",
    "is_https",
    "is_domain_ip",
    "subdomains",
    "special_chars",
    "digit_to_length_ratio",
    "specialchar_to_length_ratio",
]


def extract_features(url):
    """
    Extract URL-only lexical features.
    Does not open or visit the URL.
    """

    url = str(url).strip()
    parsed = urlparse(url if "://" in url else "//" + url)

    domain = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    length = max(len(url), 1)

    try:
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    try:
        ipaddress.ip_address(domain)
        subdomains = 0
    except ValueError:
        subdomains = max(len(domain.split(".")) - 2, 0)

    digit_count = sum(char.isdigit() for char in url)

    special_count = sum(
        not char.isalnum() for char in url
    )

    return {
        "url_length": len(url),
        "domain_length": len(domain),
        "path_length": len(path),
        "path_depth": len([p for p in path.split("/") if p]),
        "query_length": len(query),
        "query_count": len(query.split("&")) if query else 0,
        "fragment_length": len(fragment),
        "dots": url.count("."),
        "at": url.count("@"),
        "equals": url.count("="),
        "slashes": url.count("/"),
        "hyphens": url.count("-"),
        "colons": url.count(":"),
        "question_marks": url.count("?"),
        "digits": digit_count,
        "underscore": url.count("_"),
        "percent": url.count("%"),
        "uppercase": sum(c.isupper() for c in url),
        "is_https": int(parsed.scheme.lower() == "https"),
        "is_domain_ip": is_ip,
        "subdomains": subdomains,
        "special_chars": special_count,
        "digit_to_length_ratio": digit_count / length,
        "specialchar_to_length_ratio": special_count / length,
    }
