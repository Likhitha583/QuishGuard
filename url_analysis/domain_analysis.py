import sys
from urllib.parse import urlparse
import tldextract


BRAND_WATCHLIST = (
    "google",
    "microsoft",
    "apple",
    "amazon",
    "paypal",
    "sbi",
    "hdfc",
    "icici",
    "paytm",
    "instagram",
    "netflix",
)


def extract_domain_parts(url: str) -> dict[str, object]:
    target = url if "://" in url else "https://" + url
    host = (urlparse(target).hostname or "").lower()
    ext = tldextract.extract(host)
    subdomain = ext.subdomain or ""
    domain = ext.domain or ""
    suffix = ext.suffix or ""
    registered = f"{domain}.{suffix}" if domain and suffix else host
    sub_count = len([p for p in subdomain.split(".") if p])
    return {
        "host": host,
        "subdomain": subdomain,
        "registered_domain": registered,
        "domain": domain,
        "suffix": suffix,
        "subdomain_count": sub_count,
    }


def detect_punycode(host: str) -> bool:
    labels = host.lower().split(".")
    return any(label.startswith("xn--") for label in labels)


def compute_brand_similarity(domain: str, watchlist: tuple[str, ...] = BRAND_WATCHLIST) -> dict[str, object]:
    best_brand = ""
    best_score = 0.0
    if not domain:
        return {"matched_brand": "", "similarity": 0.0, "is_lookalike": False}
    for brand in watchlist:
        if domain == brand:
            continue
        if brand in domain:
            score = 0.85
        else:
            common = len(set(domain) & set(brand))
            denom = max(len(domain), len(brand), 1)
            score = round(common / denom, 2)
        if score > best_score:
            best_score = score
            best_brand = brand
    return {
        "matched_brand": best_brand,
        "similarity": best_score,
        "is_lookalike": best_score >= 0.75,
    }


def analyze_domain(url: str) -> dict[str, object]:
    parts = extract_domain_parts(url)
    host = str(parts["host"])
    domain = str(parts["domain"])
    punycode = detect_punycode(host)
    lookalike = compute_brand_similarity(domain)
    return {
        **parts,
        "is_punycode": punycode,
        "lookalike": lookalike,
    }


def run_tests() -> dict[str, int]:
    passed = 0
    failed = 0

    d1 = analyze_domain("https://xn--pypal-4ve.com/signin")
    if d1["is_punycode"] == True:
        passed += 1
    else:
        failed += 1

    d2 = analyze_domain("https://a.b.c.d.example.org")
    if d2["subdomain_count"] == 4:
        passed += 1
    else:
        failed += 1

    print(f"domain_analysis tests: {passed} passed, {failed} failed")
    return {"passed": passed, "failed": failed}


def run_cli(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "test":
        run_tests()
        return
    print(analyze_domain(args[0]))