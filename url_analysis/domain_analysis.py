import sys
from urllib.parse import urlparse
import tldextract
from security.brand_detection import compute_brand_similarity as compute_configured_brand_similarity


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


def compute_brand_similarity(
    domain: str,
    watchlist: tuple[str, ...] | None = None,
    registered_domain: str = "",
) -> dict[str, object]:
    return compute_configured_brand_similarity(
        domain, watchlist, registered_domain=registered_domain
    )


def analyze_domain(url: str) -> dict[str, object]:
    parts = extract_domain_parts(url)
    host = str(parts["host"])
    domain = str(parts["domain"])
    punycode = detect_punycode(host)
    lookalike = compute_brand_similarity(
        domain,
        registered_domain=str(parts["registered_domain"]),
    )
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