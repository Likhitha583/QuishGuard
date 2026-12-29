"""
tests/benchmark.py
==================
Stratified benchmark runner for QuishGuard detection quality.

Usage:
    python tests/benchmark.py

Exit 0 when overall macro-F1 >= 0.80, else exit 1.
Results written to tests/benchmark_results.json.

Verdicts mapped to binary threat/no-threat for per-category P/R/F1:
    "Safe"         → negative (0)
    "Needs Review" → positive (1)   (conservative: treat as flagged)
    "Suspicious"   → positive (1)
    "Dangerous"    → positive (1)
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from detection.risk_scoring import score_url

RESULTS_PATH = PROJECT_ROOT / "tests" / "benchmark_results.json"

# ---------------------------------------------------------------------------
# Benchmark suite
# (url, expected_verdict, category)
# expected_verdict must be one of: Safe | Suspicious | Dangerous | Needs Review
# ---------------------------------------------------------------------------
BENCHMARK_SUITE: list[tuple[str, str, str]] = [
    # ---- Safe baselines ----
    ("https://github.com",                                         "Safe",        "benign"),
    ("https://google.com",                                         "Safe",        "benign"),
    ("https://stackoverflow.com/questions",                        "Safe",        "benign"),
    ("https://wikipedia.org/wiki/Phishing",                        "Safe",        "benign"),
    ("https://python.org/downloads",                               "Safe",        "benign"),

    # ---- SSRF blocks (expect Dangerous because validate_url returns blocked) ----
    ("http://127.0.0.1/admin",                                     "Dangerous",   "ssrf_block"),
    ("http://192.168.1.1/router",                                   "Dangerous",   "ssrf_block"),
    ("http://10.0.0.1/secret",                                     "Dangerous",   "ssrf_block"),
    ("http://169.254.169.254/latest/meta-data/",                   "Dangerous",   "ssrf_block"),

    # ---- Malformed numeric hosts ----
    ("http://19.0.06",                                             "Dangerous",   "malformed_host"),
    ("http://0x7f000001/",                                         "Dangerous",   "malformed_host"),
    ("https://xn--pypal-4ve.com/signin",                           "Suspicious",  "malformed_host"),

    # ---- Non-URL QR payloads ----
    ("upi://pay?pa=merchant@bank",                                  "Suspicious",  "non_url_qr"),

    # ---- Brand lookalikes ----
    ("https://paypa1.com/signin",                                  "Suspicious",  "brand_lookalike"),
    ("https://micosoft-update.com/security",                       "Suspicious",  "brand_lookalike"),
    ("https://appie-id-verify.com/login",                          "Suspicious",  "brand_lookalike"),

    # ---- Credential-phishing paths ----
    ("https://secure-login.xyz/account/update",                    "Suspicious",  "credential_phish"),
    ("https://banking-verify.top/wp-login.php",                    "Suspicious",  "credential_phish"),
    ("https://portal.example.com/reset-password?token=abc123",     "Suspicious",  "credential_phish"),
    ("https://signin-microsoft.cf/confirm",                        "Suspicious",  "credential_phish"),

    # ---- Malware / executable lures ----
    ("https://cdn.example.com/setup.exe",                          "Suspicious",  "malware_lure"),
    ("https://downloads.evil.com/photoshop-crack.zip",             "Suspicious",  "malware_lure"),
    ("https://free-tools.pw/keygen-windows.msi",                   "Suspicious",  "malware_lure"),
    ("https://evil.com/invoice.pdf.exe",                           "Suspicious",  "malware_lure"),
    ("https://patch-site.xyz/trojan-remover.exe",                  "Suspicious",  "malware_lure"),

    # ---- Redirect chain indicators ----
    ("https://bit.ly/xyz123",                                      "Suspicious",  "redirect_chain"),
    ("https://tinyurl.com/phishing",                               "Suspicious",  "redirect_chain"),
    ("https://ow.ly/redirect/evil",                                "Suspicious",  "redirect_chain"),

    # ---- High-entropy tokens ----
    ("https://evil.com/d/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uVwXyZ",   "Suspicious",  "high_entropy"),
    ("https://tracker.example.com/?sid=x9K2mP7qA3dR8nL0wE5vH4bJ",   "Suspicious",  "high_entropy"),

    # ---- IP literal host ----
    ("http://185.220.101.42/payload",                              "Suspicious",  "ip_host"),
    ("https://45.33.32.156/login",                                 "Suspicious",  "ip_host"),
]

# ---------------------------------------------------------------------------
# Verdict classification helpers
# ---------------------------------------------------------------------------
POSITIVE_VERDICTS = {"Suspicious", "Dangerous", "Needs Review"}
NEGATIVE_VERDICTS = {"Safe"}
ALL_VERDICTS      = {"Safe", "Suspicious", "Dangerous", "Needs Review"}


def _is_positive(verdict: str) -> bool:
    return verdict in POSITIVE_VERDICTS


def _safe_div(numerator: float, denominator: float) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


# ---------------------------------------------------------------------------
# Benchmark runner
# ---------------------------------------------------------------------------

def run_benchmark() -> dict:
    per_category: dict[str, dict] = defaultdict(
        lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "entries": []}
    )
    # Confusion matrix: actual -> predicted -> count
    confusion: dict[str, dict[str, int]] = {
        v: {w: 0 for w in ALL_VERDICTS} for v in ALL_VERDICTS
    }

    all_tp = all_fp = all_fn = all_tn = 0

    for url, expected, category in BENCHMARK_SUITE:
        result  = score_url(url, use_live_intel=False)
        actual  = result.get("verdict", "Needs Review")

        # Map to confusion matrix (use "Needs Review" as catch-all for unknowns)
        actual_key   = actual   if actual   in ALL_VERDICTS else "Needs Review"
        expected_key = expected if expected in ALL_VERDICTS else "Needs Review"
        confusion[expected_key][actual_key] += 1

        # Binary TP/FP/FN/TN
        expected_pos = _is_positive(expected)
        actual_pos   = _is_positive(actual)

        cat = per_category[category]
        entry = {"url": url, "expected": expected, "actual": actual}

        if expected_pos and actual_pos:
            cat["tp"] += 1; all_tp += 1; entry["result"] = "TP"
        elif not expected_pos and actual_pos:
            cat["fp"] += 1; all_fp += 1; entry["result"] = "FP"
        elif expected_pos and not actual_pos:
            cat["fn"] += 1; all_fn += 1; entry["result"] = "FN"
        else:
            cat["tn"] += 1; all_tn += 1; entry["result"] = "TN"
        cat["entries"].append(entry)

    # --- Per-category metrics ---
    category_metrics: dict[str, dict] = {}
    for cat, counts in per_category.items():
        tp, fp, fn, tn = counts["tp"], counts["fp"], counts["fn"], counts["tn"]
        precision = _safe_div(tp, tp + fp)
        recall    = _safe_div(tp, tp + fn)
        f1        = _safe_div(2 * precision * recall, precision + recall)
        fpr       = _safe_div(fp, fp + tn)
        fnr       = _safe_div(fn, fn + tp)
        category_metrics[cat] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall,
            "f1": f1, "fpr": fpr, "fnr": fnr,
            "entries": counts["entries"],
        }

    # --- Overall metrics ---
    overall_precision = _safe_div(all_tp, all_tp + all_fp)
    overall_recall    = _safe_div(all_tp, all_tp + all_fn)
    overall_f1        = _safe_div(
        2 * overall_precision * overall_recall,
        overall_precision + overall_recall,
    )
    overall_fpr = _safe_div(all_fp, all_fp + all_tn)
    overall_fnr = _safe_div(all_fn, all_fn + all_tp)

    report = {
        "overall": {
            "total": len(BENCHMARK_SUITE),
            "tp": all_tp, "fp": all_fp, "fn": all_fn, "tn": all_tn,
            "precision": overall_precision,
            "recall": overall_recall,
            "f1": overall_f1,
            "fpr": overall_fpr,
            "fnr": overall_fnr,
        },
        "per_category": category_metrics,
        "confusion_matrix": confusion,
        "passes_gate": overall_f1 >= 0.80,
    }

    RESULTS_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _print_report(report: dict) -> None:
    ov = report["overall"]
    print("\n=== QuishGuard Benchmark Results ===")
    print(f"Total entries : {ov['total']}")
    print(f"TP / FP / FN / TN : {ov['tp']} / {ov['fp']} / {ov['fn']} / {ov['tn']}")
    print(f"Precision     : {ov['precision']:.4f}")
    print(f"Recall        : {ov['recall']:.4f}")
    print(f"F1            : {ov['f1']:.4f}")
    print(f"FPR           : {ov['fpr']:.4f}")
    print(f"FNR           : {ov['fnr']:.4f}")
    print(f"\nF1 gate (>= 0.80): {'PASS ✅' if report['passes_gate'] else 'FAIL ❌'}")

    print("\n--- Per-Category ---")
    for cat, m in sorted(report["per_category"].items()):
        print(
            f"  {cat:<22} P={m['precision']:.2f}  R={m['recall']:.2f}  "
            f"F1={m['f1']:.2f}  FPR={m['fpr']:.2f}  FNR={m['fnr']:.2f}"
        )

    print("\n--- Confusion Matrix (rows=actual, cols=predicted) ---")
    verdicts = sorted(ALL_VERDICTS)
    header = f"{'':20}" + "".join(f"{v:>14}" for v in verdicts)
    print(header)
    cm = report["confusion_matrix"]
    for actual in verdicts:
        row = f"{actual:<20}" + "".join(
            f"{cm[actual].get(pred, 0):>14}" for pred in verdicts
        )
        print(row)

    print("\n--- Missed detections (FN) ---")
    for cat, m in report["per_category"].items():
        for e in m["entries"]:
            if e["result"] == "FN":
                print(f"  FN  [{cat}]  expected={e['expected']}  got={e['actual']}  {e['url']}")

    print("\n--- False positives (FP) ---")
    for cat, m in report["per_category"].items():
        for e in m["entries"]:
            if e["result"] == "FP":
                print(f"  FP  [{cat}]  expected={e['expected']}  got={e['actual']}  {e['url']}")

    print(f"\nFull results: {RESULTS_PATH}")


if __name__ == "__main__":
    report = run_benchmark()
    _print_report(report)
    sys.exit(0 if report["passes_gate"] else 1)
