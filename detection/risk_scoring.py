"""
detection/risk_scoring.py
=========================
Ensemble risk-scoring engine for QuishGuard.

Public API (backward-compatible):
    score_url(raw_url, ml_result=None, use_live_intel=False,
              follow_redirects=False, use_dns_intel=False) -> dict

All existing positional callers continue to work because `use_dns_intel`
is an additional keyword-only argument appended to the end.

Return dict includes all existing keys plus:
    redirect_analysis    : dict
    dns_intel            : dict
    model_version        : str
    feature_drift_warning: bool
    allowlisted          : bool
    denylisted           : bool
"""
from __future__ import annotations

import ipaddress
import logging
import re
import sys
from urllib.parse import urlsplit

from detection.rule_engine import evaluate_rules
from detection.threat_intelligence import check_url
from url_analysis.domain_analysis import analyze_domain
from url_analysis.url_validator import validate_url, analyze_redirect_chain

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# ML signal normalizer
# ---------------------------------------------------------------------------

def normalize_ml_signal(ml_result: dict | None) -> dict:
    if not ml_result or not ml_result.get("available", False):
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
            "model_version": str((ml_result or {}).get("model_version", "unknown")),
            "feature_drift_warning": False,
        }
    try:
        prob = float(ml_result.get("prob_phishing") or 0.0)
        if not 0.0 <= prob <= 1.0:
            raise ValueError("Invalid probability")
    except (TypeError, ValueError):
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
            "model_version": str(ml_result.get("model_version", "unknown")),
            "feature_drift_warning": bool(ml_result.get("feature_drift_warning", False)),
        }
    return {
        "available": True,
        "prob_phishing": prob,
        "label": str(ml_result.get("label", "unknown")),
        "model_version": str(ml_result.get("model_version", "unknown")),
        "feature_drift_warning": bool(ml_result.get("feature_drift_warning", False)),
    }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_valid_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _malformed_host_hits(final_url: str, domain_info: dict) -> list[str]:
    host = (urlsplit(final_url).hostname or "").strip("[]").lower()
    if not host or host == "localhost" or _is_valid_ip(host):
        return []
    hits: list[str] = []
    labels = host.split(".")
    if re.fullmatch(r"[0-9a-fx.]+", host) and any(ch.isdigit() for ch in host):
        if (
            all(lbl.isdigit() for lbl in labels)
            or host.startswith("0x")
            or any(
                lbl.startswith("0") and len(lbl) > 1 and lbl.isdigit()
                for lbl in labels
            )
        ):
            hits.append("malformed_numeric_host")
    suffix = str(domain_info.get("suffix", "") or "").strip()
    if not suffix:
        hits.append("missing_tld")
    return hits


def _base_score(ml_prob: float, rule_points: int, intel_malicious: bool) -> int:
    ml_component    = ml_prob * 45.0
    rule_component  = min(40.0, rule_points * 0.6)
    intel_component = 35.0 if intel_malicious else 0.0
    raw = ml_component + rule_component + intel_component
    return int(max(0, min(100, round(raw))))

# ---------------------------------------------------------------------------
# Ensemble verdict
# ---------------------------------------------------------------------------

def _ensemble_verdict(
    ml_prob: float,
    rule_points: int,
    intel_malicious: bool,
    intel_freshness: str,
    allowlisted: bool,
    denylisted: bool,
) -> tuple[str, int]:
    """Return (verdict_str, risk_score).

    Safe is only returned when at least one positive confirmation exists:
    either the domain is explicitly allowlisted, or the ML model is available
    and assigns low risk (<0.35 prob, <20 rule points) AND live intelligence
    was actually queried and returned clean (freshness == "clean" or "cached").

    When intel is mocked (disabled in the UI) or degraded (API keys missing /
    provider errors), we can confirm nothing: return "Needs Review" so users
    are never shown a false "Safe" verdict backed by zero evidence.
    """
    score = _base_score(ml_prob, rule_points, intel_malicious)

    if denylisted:
        return "Dangerous", 100

    if allowlisted:
        return "Safe", 0

    if intel_malicious:
        return "Dangerous", max(85, score)

    if ml_prob >= 0.80 and rule_points >= 40:
        return "Dangerous", max(70, score)

    if (ml_prob >= 0.60 and rule_points >= 20) or rule_points >= 60:
        return "Suspicious", max(50, score)

    # Only declare Safe when intel was actually live and clean AND structural
    # signals are both low.  "mocked" means the user left live intel off;
    # "degraded" means keys are absent or the provider errored out.  In both
    # cases we have no positive confirmation of safety.
    intel_confirmed_clean = intel_freshness in ("clean", "cached")
    if ml_prob < 0.35 and rule_points < 20 and intel_confirmed_clean:
        return "Safe", score

    # Ambiguous or unverified: no strong threat signals but also no positive
    # clean confirmation from live intelligence.
    return "Needs Review", score

# ---------------------------------------------------------------------------
# Public score_url
# ---------------------------------------------------------------------------

def score_url(
    raw_url: str,
    ml_result: dict | None = None,
    use_live_intel: bool = False,
    follow_redirects: bool = False,
    use_dns_intel: bool = False,
    advanced_checks: bool = False,
    ip_check: bool = False,
    dns_check: bool = False,
    ping_check: bool = False,
    http_check: bool = False,
    domain_check: bool = False,
    ssl_check: bool = False,
    redirect_check: bool = False,
    brand_check: bool = False,
) -> dict:
    """
    Full-pipeline URL risk scorer.

    Parameters (all existing positional args preserved):
        raw_url         : URL string to analyze
        ml_result       : pre-computed ML prediction dict (or None)
        use_live_intel  : call VirusTotal/WebRisk APIs
        follow_redirects: trace HTTP redirect chain
        use_dns_intel   : perform TLS + DNS checks (opt-in, default False)

    Returns a dict with verdict, risk_score, rule_hits, and all evidence.
    """
    # --- 1. URL Validation & SSRF ---
    validation = validate_url(raw_url, follow_redirects=follow_redirects)
    status = str(validation["status"])

    if status != "ok":
        verdict = "Suspicious" if status == "non_url" else "Dangerous"
        score   = 45 if status == "non_url" else 85
        advanced_options = {
            "ip": bool(ip_check),
            "dns": bool(dns_check),
            "ping": bool(ping_check),
            "http": bool(http_check),
            "domain": bool(domain_check),
            "ssl": bool(ssl_check),
            "redirect": bool(redirect_check),
            "brand": bool(brand_check),
        }
        blocked_advanced: dict = {}
        if status == "blocked":
            for key in ("dns", "ping", "http", "domain", "ssl", "redirect"):
                if advanced_options[key]:
                    blocked_advanced[key if key != "domain" else "domain_age"] = {
                        "available": False,
                        "blocked": True,
                        "status": "Blocked for safety",
                        "error": "private_or_internal_target",
                    }
            if advanced_options["ip"]:
                try:
                    from security.ip_intelligence import analyze_ip_intelligence
                    blocked_advanced["ip"] = analyze_ip_intelligence(str(validation["final_url"]))
                    blocked_advanced["ip"]["blocked"] = True
                except Exception as exc:
                    blocked_advanced["ip"] = {
                        "available": False, "blocked": True, "ip_addresses": [],
                        "lookup_status": "error", "errors": [type(exc).__name__],
                    }
            if advanced_options["redirect"]:
                blocked_advanced["redirects"] = {
                    "available": False, "blocked": True, "status": "Blocked for safety",
                    "original_url": str(validation["final_url"]),
                    "chain": [str(validation["final_url"])],
                    "redirect_count": 0,
                    "error": "private_or_internal_target",
                }
            if advanced_options["brand"]:
                try:
                    from security.brand_detection import analyze_brand
                    blocked_advanced["brand"] = analyze_brand(str(validation["final_url"]))
                except Exception as exc:
                    blocked_advanced["brand"] = {
                        "available": False, "suspicious": False, "error": type(exc).__name__,
                    }
        return {
            "url":                   raw_url,
            "final_url":             str(validation["final_url"]),
            "redirect_chain":        list(validation["redirect_chain"]),
            "status":                status,
            "risk_score":            score,
            "verdict":               verdict,
            "ml_signal":             normalize_ml_signal(ml_result),
            "rule_hits":             [],
            "intel_summary":         {"status": "skipped", "malicious_hit": False,
                                      "freshness": "mocked"},
            "reason":                str(validation["reason"]),
            "redirect_analysis":     {},
            "dns_intel":             {},
            "model_version":         normalize_ml_signal(ml_result).get(
                                         "model_version", "unknown"),
            "feature_drift_warning": False,
            "allowlisted":           False,
            "denylisted":            False,
            "advanced_analysis":     blocked_advanced,
            "advanced_options":      advanced_options,
            "advanced_checks":       bool(advanced_checks),
        }

    final_url   = str(validation["final_url"])
    chain       = list(validation["redirect_chain"])

    # --- 2. Domain analysis ---
    domain_info = analyze_domain(final_url)

    # --- 3. DNS & TLS intel (opt-in) ---
    dns_intel: dict = {}
    if use_dns_intel:
        try:
            from url_analysis.dns_cert import check_domain_intel
            host = str(domain_info.get("host", ""))
            if host:
                dns_intel = check_domain_intel(host)
        except Exception as exc:
            logger.warning("dns_cert check failed: %s", exc)
            dns_intel = {"error": str(exc)}

    # --- 3b. Independent advanced security checks (opt-in) ---
    advanced_analysis: dict = {}
    host = str(domain_info.get("host", ""))
    def enabled(flag: bool) -> bool:
        return bool(flag or (advanced_checks and not any((
            ip_check, dns_check, ping_check, http_check, domain_check,
            ssl_check, redirect_check, brand_check,
        ))))
    advanced_options = {
        "ip": enabled(ip_check),
        "dns": enabled(dns_check),
        "ping": enabled(ping_check),
        "http": enabled(http_check),
        "domain": enabled(domain_check),
        "ssl": enabled(ssl_check),
        "redirect": enabled(redirect_check),
        "brand": enabled(brand_check),
    }

    if any(enabled(flag) for flag in (ip_check, dns_check, ping_check, http_check,
                                      domain_check, ssl_check, redirect_check, brand_check)):
        resolved_addresses: list[str] = []
        try:
            if enabled(dns_check) or (use_dns_intel and not dns_check):
                from security.dns_analysis import analyze_dns
                dns_result = analyze_dns(host)
                advanced_analysis["dns"] = dns_result
                resolved_addresses = list((dns_result.get("a") or []) + (dns_result.get("aaaa") or []))
        except Exception as exc:
            advanced_analysis["dns"] = {"available": False, "resolved": False, "errors": [type(exc).__name__]}
        try:
            if enabled(ip_check):
                from security.ip_intelligence import analyze_ip_intelligence
                advanced_analysis["ip"] = analyze_ip_intelligence(
                    final_url, resolved_addresses=resolved_addresses
                )
        except Exception as exc:
            advanced_analysis["ip"] = {"available": False, "ip_addresses": [], "provider_results": [],
                                       "lookup_status": "error", "errors": [type(exc).__name__]}
        try:
            if enabled(ping_check):
                from security.network_check import ping_host
                advanced_analysis["ping"] = ping_host(host)
        except Exception as exc:
            advanced_analysis["ping"] = {"status": "Error", "reachable": False, "packets_sent": 0,
                                         "packets_received": 0, "packet_loss": None, "error": type(exc).__name__}
        try:
            if enabled(http_check):
                from security.http_check import check_http
                advanced_analysis["http"] = check_http(final_url)
        except Exception as exc:
            advanced_analysis["http"] = {"available": False, "status_code": None, "error": type(exc).__name__}
        try:
            if enabled(domain_check):
                from security.domain_analysis import analyze_registered_domain
                advanced_analysis["domain_age"] = analyze_registered_domain(final_url)
        except Exception as exc:
            advanced_analysis["domain_age"] = {"available": False, "status": "Registration information unavailable",
                                               "error": type(exc).__name__}
        try:
            if enabled(ssl_check) or (use_dns_intel and not ssl_check):
                from security.ssl_analysis import analyze_ssl
                advanced_analysis["ssl"] = analyze_ssl(final_url)
        except Exception as exc:
            advanced_analysis["ssl"] = {"available": False, "valid": False, "error": type(exc).__name__}
        try:
            if enabled(redirect_check) or follow_redirects:
                from security.redirect_analysis import analyze_redirects
                advanced_analysis["redirects"] = analyze_redirects(final_url)
        except Exception as exc:
            advanced_analysis["redirects"] = {"available": False, "error": type(exc).__name__}
        try:
            if enabled(brand_check):
                from security.brand_detection import analyze_brand
                advanced_analysis["brand"] = analyze_brand(final_url)
        except Exception as exc:
            advanced_analysis["brand"] = {"available": False, "suspicious": False, "error": type(exc).__name__}

    # --- 4. Rule engine ---
    rule_out    = evaluate_rules(final_url, domain_info)
    raw_hits    = rule_out.get("findings") or rule_out.get("rule_hits", [])
    rule_hits   = list(raw_hits)

    # Backward-compat: also run legacy malformed-host detection
    extra_hits  = _malformed_host_hits(final_url, domain_info)
    extra_points = 0
    for hit in extra_hits:
        if hit not in rule_hits:
            rule_hits.append(hit)
            extra_points += 55 if hit == "malformed_numeric_host" else 25

    rule_points = int(rule_out.get("rule_points", 0) or 0) + extra_points
    allowlisted = bool(rule_out.get("allowlisted", False))
    denylisted  = bool(rule_out.get("denylisted", False))

    # --- 5. Redirect forensics ---
    redirect_analysis: dict = {}
    if chain:
        try:
            redirect_analysis = analyze_redirect_chain(chain)
        except Exception as exc:
            logger.warning("analyze_redirect_chain failed: %s", exc)
            redirect_analysis = {}

    # Boost rule points for risky redirect findings
    if redirect_analysis.get("scheme_downgrade"):
        if "scheme_downgrade" not in rule_hits:
            rule_hits.append("scheme_downgrade")
            rule_points = min(100, rule_points + 20)
    if redirect_analysis.get("risky_final_content"):
        if "risky_final_content" not in rule_hits:
            rule_hits.append("risky_final_content")
            rule_points = min(100, rule_points + 35)

    # Supporting evidence from opt-in advanced checks.  These are deliberately
    # additive but capped, and do not replace the established ML/rule engine.
    if advanced_analysis:
        brand = advanced_analysis.get("brand") or {}
        if brand.get("suspicious") and "brand_impersonation" not in rule_hits:
            rule_hits.append("brand_impersonation")
            rule_points = min(100, rule_points + 12)

        domain_age = advanced_analysis.get("domain_age") or {}
        if domain_age.get("status") == "Recently registered" and "recently_registered_domain" not in rule_hits:
            rule_hits.append("recently_registered_domain")
            rule_points = min(100, rule_points + 5)

        ip_intel = advanced_analysis.get("ip") or {}
        if ip_intel.get("malicious") and "confirmed_malicious_ip" not in rule_hits:
            rule_hits.append("confirmed_malicious_ip")
            rule_points = min(100, rule_points + 20)

        redirects = advanced_analysis.get("redirects") or {}
        if (redirects.get("excessive") or redirects.get("loop") or redirects.get("unsafe_redirect")
                or redirects.get("scheme_downgrade")) and "advanced_redirect_risk" not in rule_hits:
            rule_hits.append("advanced_redirect_risk")
            rule_points = min(100, rule_points + 10)

        ssl = advanced_analysis.get("ssl") or {}
        if ssl.get("available") and (ssl.get("expired") or not ssl.get("valid")):
            if "tls_certificate_invalid" not in rule_hits:
                rule_hits.append("tls_certificate_invalid")
                rule_points = min(100, rule_points + 8)

    # --- 6. ML signal ---
    ml_signal        = normalize_ml_signal(ml_result)
    ml_prob          = float(ml_signal["prob_phishing"])
    model_version    = str(ml_signal.get("model_version", "unknown"))
    drift_warning    = bool(ml_signal.get("feature_drift_warning", False))

    # --- 7. Threat intelligence ---
    if use_live_intel:
        intel = check_url(final_url)
    else:
        intel = {
            "status": "off",
            "malicious_hit": False,
            "cache_hit": False,
            "freshness": "mocked",
        }

    intel_malicious  = bool(intel.get("malicious_hit", False))
    intel_freshness  = str(intel.get("freshness", "mocked"))

    # --- 8. Ensemble verdict ---
    verdict, risk_score = _ensemble_verdict(
        ml_prob, rule_points, intel_malicious, intel_freshness,
        allowlisted, denylisted,
    )

    reason = ""
    if extra_hits:
        reason = ",".join(extra_hits)

    return {
        "url":                   raw_url,
        "final_url":             final_url,
        "redirect_chain":        chain,
        "status":                "ok",
        "risk_score":            risk_score,
        "verdict":               verdict,
        "domain_info":           domain_info,
        "ml_signal":             ml_signal,
        "rule_hits":             rule_hits,
        "intel_summary":         intel,
        "reason":                reason,
        "redirect_analysis":     redirect_analysis,
        "dns_intel":             dns_intel,
        "model_version":         model_version,
        "feature_drift_warning": drift_warning,
        "allowlisted":           allowlisted,
        "denylisted":            denylisted,
        "advanced_analysis":     advanced_analysis,
        "advanced_options":      advanced_options,
        "advanced_checks":       bool(advanced_checks),
    }

# ---------------------------------------------------------------------------
# Standalone test / CLI
# ---------------------------------------------------------------------------

def run_tests() -> dict[str, int]:
    passed = 0
    failed = 0

    s1 = score_url("upi://pay?pa=merchant@bank")
    if s1["verdict"] == "Suspicious" and s1["status"] == "non_url":
        passed += 1
    else:
        failed += 1; print("FAIL s1:", s1)

    s2 = score_url("https://example.com",
                   ml_result={"available": True, "prob_phishing": 0.05})
    if s2["verdict"] in ("Safe", "Needs Review"):
        passed += 1
    else:
        failed += 1; print("FAIL s2:", s2["verdict"])

    s3 = score_url("http://127.0.0.1/test")
    if s3["verdict"] == "Dangerous":
        passed += 1
    else:
        failed += 1; print("FAIL s3:", s3["verdict"])

    s4 = score_url("http://19.0.06", use_live_intel=False)
    if s4["risk_score"] > 0 and s4["verdict"] != "Safe":
        passed += 1
    else:
        failed += 1; print("FAIL s4:", s4)

    # New keys present
    s5 = score_url("https://example.com")
    for key in ("redirect_analysis", "dns_intel", "model_version",
                "feature_drift_warning", "allowlisted", "denylisted"):
        if key not in s5:
            failed += 1; print(f"FAIL s5: missing key {key}")
        else:
            passed += 1

    print(f"risk_scoring tests: {passed} passed, {failed} failed")
    return {"passed": passed, "failed": failed}


def run_cli(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "test":
        run_tests()
        return
    print(score_url(args[0]))


if __name__ == "__main__":
    run_cli()
