from __future__ import annotations

from urllib.parse import urljoin, urlsplit

import requests
import tldextract

from security.http_check import is_safe_public_hostname


def analyze_redirects(url: str, max_redirects: int = 5, timeout_sec: float = 4.0) -> dict:
    result = {"available": True, "original_url": url, "final_url": url,
              "chain": [url], "chain_status": [{"url": url, "status_code": None}],
              "redirect_count": 0, "original_domain": "", "final_domain": "",
              "cross_domain_hops": 0, "scheme_downgrade": False,
              "excessive": False, "loop": False, "unsafe_redirect": False, "error": None}
    current = url
    seen = {url.lower()}
    for hop in range(max_redirects + 1):
        try:
            parsed = urlsplit(current)
            host = parsed.hostname
        except ValueError:
            result["unsafe_redirect"] = True
            result["error"] = "invalid_url"
            break
        if parsed.scheme.lower() not in ("http", "https") or not host:
            result["unsafe_redirect"] = True
            result["error"] = "unsupported_redirect"
            break
        if not is_safe_public_hostname(host):
            result["unsafe_redirect"] = True
            result["error"] = "unsafe_redirect_destination"
            break
        try:
            response = requests.get(
                current, allow_redirects=False, timeout=timeout_sec,
                stream=True, headers={"User-Agent": "QuishGuard/1.0"},
            )
            status_code = int(response.status_code)
            if len(result["chain_status"]) == 0 or result["chain_status"][-1]["status_code"] is not None:
                result["chain_status"].append({"url": current, "status_code": status_code})
            else:
                result["chain_status"][-1]["status_code"] = status_code
            response.close()
        except requests.RequestException as exc:
            result["error"] = f"request_error: {type(exc).__name__}"
            break
        location = response.headers.get("Location")
        if response.status_code not in (301, 302, 303, 307, 308) or not location:
            break
        if hop >= max_redirects:
            result["excessive"] = True
            result["error"] = "redirect_limit_reached"
            break
        next_url = urljoin(current, location)
        if next_url.lower() in seen:
            result["loop"] = True
            result["final_url"] = next_url
            result["chain"].append(next_url)
            result["error"] = "redirect_loop"
            break
        seen.add(next_url.lower())
        result["chain"].append(next_url)
        result["chain_status"].append({"url": next_url, "status_code": None})
        result["redirect_count"] = len(result["chain"]) - 1
        current = next_url

    result["final_url"] = current
    extractor = tldextract.TLDExtract(suffix_list_urls=None)
    domains = []
    for item in result["chain"]:
        try:
            host = urlsplit(item).hostname or ""
            ext = extractor(host)
            domains.append(f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host)
        except ValueError:
            domains.append("")
    result["cross_domain_hops"] = sum(a != b for a, b in zip(domains, domains[1:]))
    result["original_domain"] = domains[0] if domains else ""
    result["final_domain"] = domains[-1] if domains else ""
    for first, second in zip(result["chain"], result["chain"][1:]):
        try:
            if urlsplit(first).scheme.lower() == "https" and urlsplit(second).scheme.lower() == "http":
                result["scheme_downgrade"] = True
        except ValueError:
            pass
    return result
