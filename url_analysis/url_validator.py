"""
url_analysis/url_validator.py
=============================
URL validation, SSRF protection, redirect tracing, and redirect forensics.

Public API (all signatures preserved):
    normalize_raw_input(raw_url) -> dict
    parse_target_url(normalized_url) -> dict
    is_private_or_loopback_host(host) -> bool
    trace_redirect_chain(url, max_hops=5, timeout_sec=4.0) -> list[str]
    analyze_redirect_chain(chain) -> dict          ← NEW
    validate_url(raw_url, follow_redirects=False) -> dict
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import sys
from urllib.parse import urlparse, urlsplit

import requests
import tldextract

logger = logging.getLogger(__name__)

NON_URL_SCHEMES = ("upi:", "mailto:", "tel:", "wifi:", "sms:", "data:", "javascript:")
PRIVATE_HOSTS = ("localhost", "0.0.0.0", "127.0.0.1", "::1")

RISKY_CONTENT_TYPES: frozenset[str] = frozenset({
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-executable",
    "application/vnd.android.package-archive",
})

RISKY_EXTENSIONS_INLINE: frozenset[str] = frozenset({
    "exe", "msi", "scr", "bat", "cmd", "ps1", "vbs", "hta",
    "apk", "iso", "dmg", "zip", "rar", "7z", "cab", "jar",
    "deb", "rpm",
})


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
    # Block cloud metadata endpoint
    if host in ("169.254.169.254", "metadata.google.internal"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
        )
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
            resp = requests.get(
                current, allow_redirects=False, timeout=timeout_sec, headers=headers
            )
        except requests.RequestException:
            break
        chain.append(current)
        location = resp.headers.get("Location")
        if resp.status_code not in (301, 302, 303, 307, 308) or not location:
            break
        current = requests.compat.urljoin(current, location)
    return chain


def analyze_redirect_chain(chain: list[str]) -> dict[str, object]:
    """
    Inspect a redirect chain (list of URLs) for forensic signals.

    Returns:
        cross_domain_hops       : int   – hops where the eTLD+1 changes
        scheme_downgrade        : bool  – any https → http transition
        final_content_type      : str   – Content-Type of last hop (or "")
        final_content_disposition : str
        risky_final_content     : bool  – True if final hop delivers executable/archive
    """
    result: dict[str, object] = {
        "cross_domain_hops": 0,
        "scheme_downgrade": False,
        "final_content_type": "",
        "final_content_disposition": "",
        "risky_final_content": False,
    }

    if not chain:
        return result

    # Count cross-domain hops and scheme downgrades
    cross_domain = 0
    scheme_downgrade = False
    for i in range(1, len(chain)):
        prev_ext = tldextract.extract(chain[i - 1])
        curr_ext = tldextract.extract(chain[i])
        prev_reg = f"{prev_ext.domain}.{prev_ext.suffix}"
        curr_reg = f"{curr_ext.domain}.{curr_ext.suffix}"
        if prev_reg != curr_reg:
            cross_domain += 1
        # Scheme downgrade
        prev_scheme = urlsplit(chain[i - 1]).scheme.lower()
        curr_scheme = urlsplit(chain[i]).scheme.lower()
        if prev_scheme == "https" and curr_scheme == "http":
            scheme_downgrade = True

    result["cross_domain_hops"] = cross_domain
    result["scheme_downgrade"] = scheme_downgrade

    # Inspect final-hop headers with HEAD request (SSRF-guarded)
    final_url = chain[-1]
    final_host = (urlsplit(final_url).hostname or "").lower()
    if final_host and not is_private_or_loopback_host(final_host):
        try:
            resp = requests.head(
                final_url,
                allow_redirects=False,
                timeout=4.0,
                headers={"User-Agent": "QuishGuard/1.0"},
            )
            ct = resp.headers.get("Content-Type", "").lower().split(";")[0].strip()
            cd = resp.headers.get("Content-Disposition", "")
            result["final_content_type"] = ct
            result["final_content_disposition"] = cd

            risky = False
            if ct in RISKY_CONTENT_TYPES:
                risky = True
            if not risky and "attachment" in cd.lower():
                # Check filename extension in Content-Disposition
                import re
                fname_match = re.search(r'filename[^;=\n]*=\s*[\'"]?([^\'";\n]+)', cd, re.I)
                if fname_match:
                    fname = fname_match.group(1).strip()
                    ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
                    if ext in RISKY_EXTENSIONS_INLINE:
                        risky = True
            result["risky_final_content"] = risky
        except Exception as exc:
            logger.debug("analyze_redirect_chain HEAD failed for %s: %s", final_url, exc)

    return result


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

    # analyze_redirect_chain smoke test
    chain = ["https://bit.ly/xyz", "https://evil.tk/payload.exe"]
    ra = analyze_redirect_chain(chain)
    if isinstance(ra["cross_domain_hops"], int) and ra["cross_domain_hops"] >= 1:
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
