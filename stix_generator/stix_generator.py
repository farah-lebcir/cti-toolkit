"""
STIX 2.1 Bundle Generator
==========================
Reads a CSV file of IOCs and produces a valid STIX 2.1 bundle (JSON).

CSV format expected:
    type,value,score,feed,first_seen
    ip,185.220.101.1,87,abuseipdb,2024-01-15
    url,http://evil.com/payload,72,urlhaus,2024-02-01
    domain,malware-c2.net,65,misp,2024-01-20
    malware,bd22ac4b395033f89dafb32754e5e156,95,malwarebazaar,2024-03-01

Usage:
    python stix_generator.py --input iocs.csv --output bundle.json

Author: LEBCIR Farah
"""

import csv
import json
import uuid
import argparse
from datetime import datetime, timezone


def new_uuid(object_type: str) -> str:
    return f"{object_type}--{uuid.uuid4()}"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def score_to_label(score: float) -> str:
    score = float(score)
    if score >= 80:
        return "malicious-activity"
    elif score >= 40:
        return "suspicious-activity"
    return "benign"


def build_pattern(ioc_type: str, value: str) -> str:
    patterns = {
        "ip":      f"[ipv4-addr:value = '{value}']",
        "domain":  f"[domain-name:value = '{value}']",
        "url":     f"[url:value = '{value}']",
        "malware": f"[file:hashes.'SHA256' = '{value}']",
    }
    return patterns.get(ioc_type.lower(), f"[artifact:value = '{value}']")


def csv_to_stix_bundle(input_path: str, output_path: str) -> None:
    objects = []
    now = now_iso()

    with open(input_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ioc_type  = row.get("type", "").strip().lower()
            value     = row.get("value", "").strip()
            score     = row.get("score", "0").strip()
            feed      = row.get("feed", "unknown").strip()
            first_seen = row.get("first_seen", now).strip()

            if not ioc_type or not value:
                continue

            indicator = {
                "type":         "indicator",
                "id":           new_uuid("indicator"),
                "spec_version": "2.1",
                "created":      first_seen if first_seen else now,
                "modified":     now,
                "name":         value,
                "pattern":      build_pattern(ioc_type, value),
                "pattern_type": "stix",
                "valid_from":   first_seen if first_seen else now,
                "labels":       [ioc_type, score_to_label(score)],
                "confidence":   int(float(score)),
                "extensions": {
                    "extension-definition--threatguard": {
                        "feed":       feed,
                        "ioc_type":   ioc_type,
                        "score":      float(score),
                    }
                },
            }

            objects.append(indicator)

    bundle = {
        "type":    "bundle",
        "id":      new_uuid("bundle"),
        "objects": objects,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)

    print(f"✓ Generated STIX 2.1 bundle: {output_path}")
    print(f"  Total indicators: {len(objects)}")


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Convert IOC CSV to STIX 2.1 bundle")
    parser.add_argument("--input",  required=True, help="Path to input CSV file")
    parser.add_argument("--output", required=True, help="Path to output JSON file")
    args = parser.parse_args()
    csv_to_stix_bundle(args.input, args.output)