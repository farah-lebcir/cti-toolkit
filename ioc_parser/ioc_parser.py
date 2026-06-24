"""
IOC Parser
==========
A small utility I built to extract IOCs from raw text files automatically.
Detects: IPv4 addresses, domains, URLs, MD5/SHA1/SHA256 hashes, CVE IDs.
Outputs a clean structured CSV ready to feed into stix_generator.py or ioc_decay.py.

Usage:
    python ioc_parser.py --input report.txt
    python ioc_parser.py --input report.txt --output extracted_iocs.csv

Author: LEBCIR Farah
"""

import re
import csv
import json
import argparse
from datetime import datetime, timezone
from collections import defaultdict


# --- Regex patterns ---

PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "url": re.compile(
        r"https?://[^\s\"'<>\]\)]+",
        re.IGNORECASE,
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9\-]+\.)+(?:com|net|org|io|gov|edu|mil|co|uk|de|fr|ru|cn|dz)\b",
        re.IGNORECASE,
    ),
    "md5":    re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1":   re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "cve":    re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
}

PRIVATE_RANGES = [
    re.compile(r"^10\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^127\."),
    re.compile(r"^0\."),
    re.compile(r"^255\."),
]

DEFAULT_SCORE      = 50
DEFAULT_FEED       = "unknown"
DEFAULT_FIRST_SEEN = datetime.now(timezone.utc).strftime("%Y-%m-%d")

TYPE_MAP = {
    "ipv4":   "ip",
    "domain": "domain",
    "url":    "url",
    "sha256": "malware",
    "sha1":   "malware",
    "md5":    "malware",
    "cve":    "cve",
}


def is_private_ip(ip: str) -> bool:
    return any(p.match(ip) for p in PRIVATE_RANGES)


def extract_iocs(text: str) -> dict:
    results = defaultdict(set)

    for url in PATTERNS["url"].findall(text):
        results["url"].add(url.rstrip(".,;)\"'"))

    clean_text = PATTERNS["url"].sub(" ", text)

    for ip in PATTERNS["ipv4"].findall(clean_text):
        if not is_private_ip(ip):
            results["ipv4"].add(ip)

    for domain in PATTERNS["domain"].findall(clean_text):
        if len(domain) > 4 and not re.match(r"^\d+\.\d+", domain):
            results["domain"].add(domain.lower())

    for sha256 in PATTERNS["sha256"].findall(text):
        results["sha256"].add(sha256.lower())

    for sha1 in PATTERNS["sha1"].findall(text):
        if sha1.lower() not in " ".join(results["sha256"]):
            results["sha1"].add(sha1.lower())

    for md5 in PATTERNS["md5"].findall(text):
        results["md5"].add(md5.lower())

    for cve in PATTERNS["cve"].findall(text):
        results["cve"].add(cve.upper())

    return {k: sorted(v) for k, v in results.items() if v}


def print_results(results: dict) -> None:
    total = sum(len(v) for v in results.values())
    print(f"\n{'─'*50}")
    print(f"  IOC Extraction Results — {total} indicators found")
    print(f"{'─'*50}")
    for ioc_type, values in results.items():
        print(f"\n  [{ioc_type.upper()}] ({len(values)} found)")
        for v in values:
            print(f"    • {v}")
    print(f"\n{'─'*50}\n")


def save_csv(results: dict, output_path: str) -> None:
    rows = []
    for ioc_type, values in results.items():
        csv_type = TYPE_MAP.get(ioc_type, ioc_type)
        for value in values:
            rows.append({
                "type":       csv_type,
                "value":      value,
                "score":      DEFAULT_SCORE,
                "feed":       DEFAULT_FEED,
                "first_seen": DEFAULT_FIRST_SEEN,
            })

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["type", "value", "score", "feed", "first_seen"])
        writer.writeheader()
        writer.writerows(rows)

    print(f"  Saved {len(rows)} IOCs to {output_path}")
    print(f"  Tip: open the CSV and update score, feed, and first_seen for better results.\n")


# --- CLI ---

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract IOCs from a text file")
    parser.add_argument("--input",  required=True, help="Path to input text file")
    parser.add_argument("--output", required=False, help="Path to output CSV file (optional)")
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()

    results = extract_iocs(text)
    print_results(results)

    if args.output:
        save_csv(results, args.output)