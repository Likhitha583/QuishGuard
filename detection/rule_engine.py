import ipaddress
import sys
from urllib.parse import urlparse


SHORTENER_DOMAINS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
)
LURE_KEYWORDS = (
    "login",
    "verify",
    "update",
    "account",
    "secure",
    "wallet",
    "kyc",
    "refund",
    "signin",
)
STANDARD_PORTS = (80, 443)


def check_ip_literal(host: str) -> dict[str, object] | None:
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return {"code": "ip_literal_host", "points": 25, "evidence": host}
    except ValueError:
        return None


def check_credentials_and_port(url: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    target = url if "://" in url else "https://" + url
    parsed = urlparse(target)
    if "@" in (parsed.netloc or ""):
        findings.append({"code": "userinfo_at_symbol", "points": 20, "evidence": parsed.netloc})
    port = parsed.port
    if port is not None and port not in STANDARD_PORTS:
        findings.append({"code": "non_standard_port", "points": 15, "evidence": str(port)})
    return findings


def check_shortener_and_keywords(url: str, domain_info: dict[str, object]) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    registered = str(domain_info.get("registered_domain", "")).lower()
    if registered in SHORTENER_DOMAINS:
        findings.append({"code": "url_shortener", "points": 15, "evidence": registered})
    sub_count = int(domain_info.get("subdomain_count", 0))
    if sub_count >= 3:
        findings.append({"code": "excessive_subdomains", "points": 10, "evidence": str(sub_count)})
    if bool(domain_info.get("is_punycode", False)):
        findings.append({"code": "punycode_domain", "points": 25, "evidence": str(domain_info.get("host", ""))})
    lowered = url.lower()
    matched = [kw for kw in LURE_KEYWORDS if kw in lowered]
    if len(matched) >= 2:
        findings.append({"code": "lure_keywords", "points": 15, "evidence": ",".join(matched)})
    return findings


def evaluate_rules(url: str, domain_info: dict[str, object]) -> dict[str, object]:
    host = str(domain_info.get("host", ""))
    findings: list[dict[str, object]] = []
    ip_hit = check_ip_literal(host)
    if ip_hit is not None:
        findings.append(ip_hit)
    findings.extend(check_credentials_and_port(url))
    findings.extend(check_shortener_and_keywords(url, domain_info))
    total_points = min(100, sum(int(item["points"]) for item in findings))
    return {"findings": findings, "rule_points": total_points}


def run_tests() -> dict[str, int]:
    passed = 0
    failed = 0

    r1 = evaluate_rules("http://192.168.1.50/login", {"host": "192.168.1.50", "subdomain_count": 0})
    if r1["rule_points"] == 25:
        passed += 1
    else:
        failed += 1

    r2 = evaluate_rules("https://bit.ly/abc", {"host": "bit.ly", "registered_domain": "bit.ly", "subdomain_count": 0})
    if r2["rule_points"] == 15:
        passed += 1
    else:
        failed += 1

    print(f"rule_engine tests: {passed} passed, {failed} failed")
    return {"passed": passed, "failed": failed}


def run_cli(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "test":
        run_tests()
        return
    print(evaluate_rules(args[0], {"host": urlparse(args[0]).hostname or "", "subdomain_count": 0}))