"""
datasets/augment_dataset.py
============================
Stubs for fetching external URL datasets to augment the QuishGuard training corpus.

IMPORTANT: None of these functions execute automatically.
Run from the command line with --source and --out flags:

    python datasets/augment_dataset.py --source phishtank  --out datasets/phishtank_new.csv
    python datasets/augment_dataset.py --source tranco     --out datasets/tranco_top1m.csv
    python datasets/augment_dataset.py --source openphish  --out datasets/openphish_feed.csv

Each function outputs a CSV with columns: url, label  (0=legitimate, 1=phishing)
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path


def fetch_phishtank(out_path: str | Path) -> int:
    """
    Download the PhishTank community phishing URL feed (JSON format, no API key required).

    Feed URL   : https://data.phishtank.com/data/online-valid.json
    License    : CC BY-SA 2.5 — requires attribution
    Format     : JSON list of objects; each has 'url' and 'verified' fields.
    Label      : 1 (phishing)

    Returns the number of rows written.
    """
    import json
    import urllib.request

    feed_url = "https://data.phishtank.com/data/online-valid.json"
    print(f"Fetching PhishTank feed from {feed_url} ...")
    with urllib.request.urlopen(feed_url, timeout=60) as response:  # noqa: S310
        data = json.load(response)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label"])
        for entry in data:
            url = str(entry.get("url", "")).strip()
            if url:
                writer.writerow([url, 1])
                count += 1
    print(f"Wrote {count:,} phishing URLs to {out}")
    return count


def fetch_tranco(out_path: str | Path, top_n: int = 100_000) -> int:
    """
    Download the Tranco top-1M benign domain list and produce a URL CSV.

    Feed URL   : https://tranco-list.eu/top-1m.csv.zip
    License    : Open dataset — see https://tranco-list.eu/
    Format     : CSV rank,domain; we convert domain to https://domain/
    Label      : 0 (legitimate)

    Returns the number of rows written.
    """
    import io
    import urllib.request
    import zipfile

    feed_url = "https://tranco-list.eu/top-1m.csv.zip"
    print(f"Fetching Tranco top-1M from {feed_url} ...")
    with urllib.request.urlopen(feed_url, timeout=120) as response:  # noqa: S310
        zip_bytes = response.read()

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as csv_file, out.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["url", "label"])
            reader = csv.reader(io.TextIOWrapper(csv_file, encoding="utf-8"))
            for rank_str, domain in reader:
                try:
                    rank = int(rank_str)
                except ValueError:
                    continue
                if rank > top_n:
                    break
                url = f"https://{domain.strip()}/"
                writer.writerow([url, 0])
                count += 1
    print(f"Wrote {count:,} legitimate URLs to {out}")
    return count


def fetch_openphish(out_path: str | Path) -> int:
    """
    Download the OpenPhish community feed (plain-text, one URL per line).

    Feed URL   : https://openphish.com/feed.txt
    License    : Free community tier — see https://openphish.com/
    Label      : 1 (phishing)

    Returns the number of rows written.
    """
    import urllib.request

    feed_url = "https://openphish.com/feed.txt"
    print(f"Fetching OpenPhish feed from {feed_url} ...")
    with urllib.request.urlopen(feed_url, timeout=30) as response:  # noqa: S310
        lines = response.read().decode("utf-8", errors="replace").splitlines()

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label"])
        for line in lines:
            url = line.strip()
            if url and url.startswith("http"):
                writer.writerow([url, 1])
                count += 1
    print(f"Wrote {count:,} phishing URLs to {out}")
    return count


# ---------------------------------------------------------------------------
# CLI entry-point — only runs when script is executed directly
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    _SOURCES = {
        "phishtank": fetch_phishtank,
        "tranco":    fetch_tranco,
        "openphish": fetch_openphish,
    }

    parser = argparse.ArgumentParser(
        description="Fetch external URL datasets for QuishGuard augmentation."
    )
    parser.add_argument(
        "--source",
        required=True,
        choices=list(_SOURCES.keys()),
        help="Data source to fetch.",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output CSV file path.",
    )
    args = parser.parse_args()

    fn = _SOURCES[args.source]
    rows = fn(args.out)
    sys.exit(0 if rows > 0 else 1)
