from __future__ import annotations

import os
from functools import lru_cache
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
import tldextract

extractor = tldextract.TLDExtract(suffix_list_urls=None)


@lru_cache(maxsize=128)
def _cached_rdap_lookup(registered: str, timeout_sec: float) -> tuple[int, dict | None, str | None]:
    try:
        response = requests.get(
            f"https://rdap.org/domain/{registered}",
            timeout=timeout_sec,
            headers={"Accept": "application/rdap+json", "User-Agent": "QuishGuard/1.0"},
        )
        if response.status_code != 200:
            return response.status_code, None, f"rdap_http_{response.status_code}"
        return response.status_code, response.json(), None
    except requests.Timeout:
        return 0, None, "timeout"
    except requests.RequestException as exc:
        return 0, None, f"rdap_error: {type(exc).__name__}"
    except ValueError:
        return 0, None, "invalid_rdap_response"


def analyze_registered_domain(url: str, timeout_sec: float = 4.0) -> dict:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    parts = extractor(host)
    registered = f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else host
    threshold = max(1, int(os.getenv("QUISHGUARD_NEW_DOMAIN_DAYS", "30")))
    result = {"available": False, "registered_domain": registered, "creation_date": None,
              "age_days": None, "status": "Registration information unavailable", "error": None}
    if not registered:
        result["error"] = "empty_domain"
        return result
    _status, payload, lookup_error = _cached_rdap_lookup(registered, timeout_sec)
    if lookup_error:
        result["error"] = lookup_error
        return result

    creation = None
    for event in payload.get("events", []):
        if str(event.get("eventAction", "")).lower() in ("registration", "registered"):
            creation = event.get("eventDate")
            break
    if not creation:
        result["error"] = "creation_date_unavailable"
        return result
    try:
        parsed = datetime.fromisoformat(str(creation).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = max(0, (datetime.now(timezone.utc) - parsed).days)
        result.update({
            "available": True,
            "creation_date": parsed.isoformat(),
            "age_days": age,
            "status": "Recently registered" if age <= threshold else "Established domain",
        })
    except (TypeError, ValueError):
        result["error"] = "invalid_creation_date"
    return result
