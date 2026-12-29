"""
datasets/audit_dataset.py
=========================
Streams the QuishGuard URL dataset to produce a JSON audit report without
loading the entire file into RAM.

Usage:
    python datasets/audit_dataset.py
    python datasets/audit_dataset.py --download   # (not implemented; raises error)

Output:
    datasets/audit_report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import pandas as pd
import tldextract

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_DIR  = PROJECT_ROOT / "datasets"
REPORT_PATH  = DATASET_DIR / "audit_report.json"
CHUNK_SIZE   = 100_000


def _extract_tld(url: str) -> str:
    try:
        return tldextract.extract(str(url)).suffix or "unknown"
    except Exception:
        return "unknown"


def _extract_domain(url: str) -> str:
    try:
        ext = tldextract.extract(str(url))
        return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else "unknown"
    except Exception:
        return "unknown"


def audit_dataset(download: bool = False) -> dict:
    if download:
        raise NotImplementedError(
            "--download is not yet implemented. Add fetch logic to "
            "datasets/augment_dataset.py and re-run."
        )

    csv_files = sorted(DATASET_DIR.glob("urls_*.csv"))
    if not csv_files:
        print(f"No dataset CSV files found in {DATASET_DIR}", file=sys.stderr)
        return {}

    total_rows    = 0
    class_counts  = Counter()
    url_set: set[str] = set()
    duplicate_count   = 0
    tld_counter   = Counter()
    domain_set: set[str] = set()

    for csv_file in csv_files:
        print(f"Streaming: {csv_file.name}")
        try:
            for chunk in pd.read_csv(
                csv_file,
                usecols=lambda c: c in ("url", "label"),
                chunksize=CHUNK_SIZE,
            ):
                chunk = chunk.dropna(subset=["url"])
                chunk["url"] = chunk["url"].astype(str).str.strip()
                chunk = chunk[chunk["url"] != ""]

                for _, row in chunk.iterrows():
                    url   = str(row["url"])
                    label = row.get("label")

                    total_rows += 1

                    if url in url_set:
                        duplicate_count += 1
                    else:
                        url_set.add(url)

                    try:
                        lbl = int(label)
                        class_counts[lbl] += 1
                    except (ValueError, TypeError):
                        class_counts["invalid"] += 1

                    tld = _extract_tld(url)
                    tld_counter[tld] += 1

                    domain = _extract_domain(url)
                    domain_set.add(domain)

        except Exception as exc:
            print(f"  Error reading {csv_file.name}: {exc}", file=sys.stderr)

    # Leakage estimate: with random row split (80/20), ~80% of test domains
    # will appear in training if the same domain has multiple rows.
    # Domain-stratified split avoids this entirely.
    domain_count = len(domain_set)
    leakage_risk_pct = round(
        100 * (1 - domain_count / max(total_rows - duplicate_count, 1)), 1
    )

    report = {
        "total_rows":          total_rows,
        "unique_urls":         len(url_set),
        "duplicate_urls":      duplicate_count,
        "class_balance": {
            "legitimate (0)": class_counts.get(0, 0),
            "phishing (1)":   class_counts.get(1, 0),
            "invalid_label":  class_counts.get("invalid", 0),
        },
        "tld_distribution_top20": dict(tld_counter.most_common(20)),
        "unique_domains":     domain_count,
        "leakage_risk_pct_random_split": leakage_risk_pct,
        "recommendation": (
            "Use a domain-stratified split: group rows by eTLD+1 registrable domain, "
            "then assign whole domain groups to train/val/test so no domain appears in "
            "both training and evaluation sets. This eliminates memorization leakage "
            "and gives a realistic estimate of generalization to unseen domains."
        ),
        "augmentation_sources": [
            {
                "name":    "PhishTank",
                "type":    "phishing",
                "url":     "https://www.phishtank.com/developer_info.php",
                "license": "CC BY-SA 2.5",
            },
            {
                "name":    "OpenPhish",
                "type":    "phishing",
                "url":     "https://openphish.com/feed.txt",
                "license": "Free tier (community feed)",
            },
            {
                "name":    "Tranco Top-1M",
                "type":    "benign",
                "url":     "https://tranco-list.eu/",
                "license": "Open dataset",
            },
            {
                "name":    "Certificate Transparency (crt.sh)",
                "type":    "newly_observed_domains",
                "url":     "https://crt.sh/",
                "license": "Public",
            },
        ],
        "dataset_files": [str(f.name) for f in csv_files],
    }

    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nAudit report written to: {REPORT_PATH}")
    return report


def _print_report(report: dict) -> None:
    print("\n=== Dataset Audit Report ===")
    print(f"Total rows      : {report.get('total_rows', 0):,}")
    print(f"Unique URLs     : {report.get('unique_urls', 0):,}")
    print(f"Duplicates      : {report.get('duplicate_urls', 0):,}")
    cb = report.get("class_balance", {})
    print(f"Legitimate (0)  : {cb.get('legitimate (0)', 0):,}")
    print(f"Phishing (1)    : {cb.get('phishing (1)', 0):,}")
    print(f"Unique domains  : {report.get('unique_domains', 0):,}")
    print(f"Leakage risk    : {report.get('leakage_risk_pct_random_split', 0)}%  (random split)")
    print("\nTop TLDs:")
    for tld, count in list(report.get("tld_distribution_top20", {}).items())[:10]:
        print(f"  .{tld:<15} {count:,}")
    print(f"\nRecommendation  : {report.get('recommendation', '')}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Audit the QuishGuard URL dataset.")
    parser.add_argument(
        "--download", action="store_true",
        help="Fetch external data sources (not yet implemented).",
    )
    args = parser.parse_args()

    report = audit_dataset(download=args.download)
    if report:
        _print_report(report)
