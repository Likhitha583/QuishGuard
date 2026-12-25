import sys
from detection.rule_engine import evaluate_rules
from detection.threat_intelligence import check_url
from url_analysis.domain_analysis import analyze_domain
from url_analysis.url_validator import validate_url


def normalize_ml_signal(ml_result: dict[str, object] | None) -> dict[str, object]:
    if not ml_result:
        return {"available": False, "prob_phishing": 0.0, "label": "unknown"}
    prob = float(ml_result.get("prob_phishing", 0.0))
    clamped = max(0.0, min(1.0, prob))
    return {
        "available": bool(ml_result.get("available", True)),
        "prob_phishing": clamped,
        "label": str(ml_result.get("label", "unknown")),
    }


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

    if use_live_intel:
        intel = check_url(final_url)
    else:
        intel = {"status": "mocked", "malicious_hit": False, "cache_hit": False}

    intel_malicious = bool(intel.get("malicious_hit", False))
    score = compute_weighted_score(float(ml_signal["prob_phishing"]), int(rule_out["rule_points"]), intel_malicious)
    verdict = map_verdict(score, intel_malicious)

    return {
        "url": raw_url,
        "final_url": final_url,
        "redirect_chain": list(validation["redirect_chain"]),
        "status": "ok",
        "risk_score": score,
        "verdict": verdict,
        "domain_info": domain_info,
        "ml_signal": ml_signal,
        "rule_hits": list(rule_out["findings"]),
        "intel_summary": intel,
        "reason": "",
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

    print(f"risk_scoring tests: {passed} passed, {failed} failed")
    return {"passed": passed, "failed": failed}


def run_cli(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "test":
        run_tests()
        return
    print(score_url(args[0]))