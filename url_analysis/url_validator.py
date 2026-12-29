import ipaddress
import socket
import sys
from urllib.parse import urlparse
import requests


NON_URL_SCHEMES = ("upi:", "mailto:", "tel:", "wifi:", "sms:", "data:", "javascript:")
PRIVATE_HOSTS = ("localhost", "0.0.0.0", "127.0.0.1", "::1")


def normalize_raw_input(raw_url: str) -> dict[str, object]:
    cleaned = raw_url.strip()
    if not cleaned:
        return {"status": "invalid", "url": "", "reason": "empty_input"}
    lowered = cleaned.lower()
    for prefix in NON_URL_SCHEMES:
        if lowered.startswith(prefix):
            return {"status": "non_url", "url": cleaned, "reason": "non_http_scheme"}
    if not lowered.startswith(("http://", "https://")):
        cleaned = "https://" + cleaned
    return {"status": "ok", "url": cleaned, "reason": ""}


def parse_target_url(normalized_url: str) -> dict[str, object]:
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return {
        "scheme": parsed.scheme.lower(),
        "host": host,
        "port": port,
        "path": parsed.path or "/",
    }


def is_private_or_loopback_host(host: str) -> bool:
    if not host:
        return True
    if host in PRIVATE_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        ip_text = info[4][0].split("%")[0]
        try:
            addr = ipaddress.ip_address(ip_text)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return True
        except ValueError:
            continue
    return False


def trace_redirect_chain(url: str, max_hops: int = 5, timeout_sec: float = 4.0) -> list[str]:
    chain: list[str] = []
    current = url
    headers = {"User-Agent": "QuishGuard/1.0"}
    for _ in range(max_hops):
        target = parse_target_url(current)
        if is_private_or_loopback_host(str(target["host"])):
            break
        try:
            resp = requests.get(current, allow_redirects=False, timeout=timeout_sec, headers=headers)
        except requests.RequestException:
            break
        chain.append(current)
        location = resp.headers.get("Location")
        if resp.status_code not in (301, 302, 303, 307, 308) or not location:
            break
        current = requests.compat.urljoin(current, location)
    return chain


def validate_url(raw_url: str, follow_redirects: bool = False) -> dict[str, object]:
    norm = normalize_raw_input(raw_url)
    if norm["status"] != "ok":
        return {
            "status": norm["status"],
            "input_url": raw_url,
            "normalized_url": norm["url"],
            "final_url": norm["url"],
            "redirect_chain": [],
            "ssrf_blocked": False,
            "reason": norm["reason"],
        }
    normalized_url = str(norm["url"])
    parsed = parse_target_url(normalized_url)
    host = str(parsed["host"])
    if is_private_or_loopback_host(host):
        return {
            "status": "blocked",
            "input_url": raw_url,
            "normalized_url": normalized_url,
            "final_url": normalized_url,
            "redirect_chain": [],
            "ssrf_blocked": True,
            "reason": "private_or_loopback_host",
        }
    chain = trace_redirect_chain(normalized_url) if follow_redirects else [normalized_url]
    final_url = chain[-1] if chain else normalized_url
    return {
        "status": "ok",
        "input_url": raw_url,
        "normalized_url": normalized_url,
        "final_url": final_url,
        "redirect_chain": chain,
        "ssrf_blocked": False,
        "reason": "",
    }


def run_tests() -> dict[str, int]:
    passed = 0
    failed = 0

    r1 = validate_url("upi://pay?pa=test@bank")
    if r1["status"] == "non_url":
        passed += 1
    else:
        failed += 1

    r2 = validate_url("http://127.0.0.1/admin")
    if r2["ssrf_blocked"] == True:
        passed += 1
    else:
        failed += 1

    r3 = validate_url("example.com/login")
    if r3["normalized_url"] == "https://example.com/login":
        passed += 1
    else:
        failed += 1

    print(f"url_validator tests: {passed} passed, {failed} failed")
    return {"passed": passed, "failed": failed}


def run_cli(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "test":
        run_tests()
        return
    print(validate_url(args[0]))