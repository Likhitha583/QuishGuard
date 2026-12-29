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
