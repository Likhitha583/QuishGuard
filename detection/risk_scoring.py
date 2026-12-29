import ipaddress
import re
import sys
from urllib.parse import urlsplit

from detection.rule_engine import evaluate_rules
from detection.threat_intelligence import check_url
from url_analysis.domain_analysis import analyze_domain
from url_analysis.url_validator import validate_url


def normalize_ml_signal(ml_result: dict[str, object] | None) -> dict[str, object]:
    if not ml_result or not ml_result.get("available", False):
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
        }

    try:
        prob = float(ml_result.get("prob_phishing"))
        if not 0.0 <= prob <= 1.0:
            raise ValueError("Invalid probability")
    except (TypeError, ValueError):
        return {
            "available": False,
            "prob_phishing": 0.0,
            "label": "unavailable",
        }

    return {
        "available": True,
        "prob_phishing": prob,
        "label": str(ml_result.get("label", "unknown")),
    }


def _is_valid_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _malformed_host_hits(final_url: str, domain_info: dict[str, object]) -> list[str]:
    host = (urlsplit(final_url).hostname or "").strip("[]").lower()
    if not host or host == "localhost" or _is_valid_ip(host):
        return []

    hits: list[str] = []
    labels = host.split(".")

    if re.fullmatch(r"[0-9a-fx.]+", host) and any(ch.isdigit() for ch in host):
        if (
            all(lbl.isdigit() for lbl in labels)
            or host.startswith("0x")
            or any(lbl.startswith("0") and len(lbl) > 1 and lbl.isdigit() for lbl in labels)
        ):
            hits.append("malformed_numeric_host")

    suffix = str(domain_info.get("suffix", "") or "").strip()
    if not suffix:
        hits.append("missing_tld")

    return hits


def compute_weighted_score(ml_prob: float, rule_points: int, intel_malicious: bool) -> int:
    ml_points = ml_prob * 45.0
    rule_component = min(40.0, rule_points * 0.6)
    intel_component = 35.0 if intel_malicious else 0.0
    raw = ml_points + rule_component + intel_component
    return int(max(0, min(100, round(raw))))


def map_verdict(score: int, intel_malicious: bool) -> str:
    if intel_malicious or score >= 70:
        return "Dangerous"
    if score >= 35:
        return "Suspicious"
    return "Safe"


def score_url(
    raw_url: str,
    ml_result: dict[str, object] | None = None,
    use_live_intel: bool = False,
    follow_redirects: bool = False,
) -> dict[str, object]:
    validation = validate_url(raw_url, follow_redirects=follow_redirects)
    status = str(validation["status"])
    if status != "ok":
        verdict = "Suspicious" if status == "non_url" else "Dangerous"
        score = 45 if status == "non_url" else 85
        return {
            "url": raw_url,
            "final_url": str(validation["final_url"]),
            "redirect_chain": list(validation["redirect_chain"]),
            "status": status,
            "risk_score": score,
            "verdict": verdict,
            "ml_signal": normalize_ml_signal(ml_result),
            "rule_hits": [],
            "intel_summary": {"status": "skipped", "malicious_hit": False},
            "reason": str(validation["reason"]),
        }

    final_url = str(validation["final_url"])
    domain_info = analyze_domain(final_url)
    rule_out = evaluate_rules(final_url, domain_info)
    ml_signal = normalize_ml_signal(ml_result)

    raw_hits = rule_out.get("findings")
    if raw_hits is None:
        raw_hits = rule_out.get("rule_hits", [])
    rule_hits = list(raw_hits)

    extra_hits = _malformed_host_hits(final_url, domain_info)
    extra_points = 0
    for hit in extra_hits:
        if hit not in rule_hits:
            rule_hits.append(hit)
            extra_points += 55 if hit == "malformed_numeric_host" else 25

    rule_points = int(rule_out.get("rule_points", 0) or 0) + extra_points

    if use_live_intel:
        intel = check_url(final_url)
    else:
        intel = {"status": "mocked", "malicious_hit": False, "cache_hit": False}

    intel_malicious = bool(intel.get("malicious_hit", False))
    score = compute_weighted_score(
        float(ml_signal["prob_phishing"]),
        rule_points,
        intel_malicious,
    )
    verdict = map_verdict(score, intel_malicious)

    reason = ""
    if extra_hits:
        reason = ",".join(extra_hits)

    return {
        "url": raw_url,
        "final_url": final_url,
        "redirect_chain": list(validation["redirect_chain"]),
        "status": "ok",
        "risk_score": score,
        "verdict": verdict,
        "domain_info": domain_info,
        "ml_signal": ml_signal,
        "rule_hits": rule_hits,
        "intel_summary": intel,
        "reason": reason,
    }


def run_tests() -> dict[str, int]:
    passed = 0
    failed = 0

    s1 = score_url("upi://pay?pa=merchant@bank")
    if s1["verdict"] == "Suspicious" and s1["status"] == "non_url":
        passed += 1
    else:
        failed += 1

    s2 = score_url("https://example.com", ml_result={"available": True, "prob_phishing": 0.05})
    if s2["verdict"] == "Safe":
        passed += 1
    else:
        failed += 1

    s3 = score_url("http://127.0.0.1/test")
    if s3["verdict"] == "Dangerous":
        passed += 1
    else:
        failed += 1

    s4 = score_url("http://19.0.06", use_live_intel=False)
    if s4["risk_score"] > 0 and s4["verdict"] != "Safe":
        passed += 1
    else:
        failed += 1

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