"""
IOC Decay Calculator
====================
Takes a CSV of IOCs with their first-seen dates, calculates each IOC's
current reputation score today after time-based decay, flags which ones
are still above the suspicious threshold, and generates a visual chart.

Based on the decay model from:
    Barber et al., "Decaying Indicators of Compromise", arXiv:1803.11052, 2018.

Usage:
    python ioc_decay.py --input sample_iocs.csv
    python ioc_decay.py --input sample_iocs.csv --output flagged.csv --chart decay_chart.png

Author: LEBCIR Farah
"""

import csv
import argparse
from datetime import datetime, timezone

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

DECAY_RATES = {
    "url":     0.25,
    "ip":      0.50,
    "domain":  0.60,
    "malware": 1.00,
}
DECAY_PERIOD         = 180
MALICIOUS_THRESHOLD  = 80
SUSPICIOUS_THRESHOLD = 40
COLORS = {
    "url":     "#f97316",
    "ip":      "#a855f7",
    "domain":  "#4a8fb8",
    "malware": "#1ab5b5",
    "cve":     "#888899",
}


def days_since(date_str: str) -> int:
    try:
        first_seen = datetime.strptime(date_str.strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - first_seen).days)
    except ValueError:
        return 0


def apply_decay(score: float, ioc_type: str, days: int) -> float:
    rate = DECAY_RATES.get(ioc_type.lower(), 0.5)
    if rate == 1.0:
        return score
    if days >= DECAY_PERIOD:
        return score * rate
    return score * (1.0 - (1.0 - rate) * (days / DECAY_PERIOD))


def get_status(score: float) -> str:
    if score >= MALICIOUS_THRESHOLD:
        return "MALICIOUS"
    elif score >= SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS"
    return "DECAYED"


def process(input_path: str) -> list:
    rows = []
    with open(input_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ioc_type   = row.get("type", "").strip().lower()
            value      = row.get("value", "").strip()
            first_seen = row.get("first_seen", "").strip()
            feed       = row.get("feed", "unknown").strip()
            try:
                original = float(row.get("score", 50))
            except ValueError:
                original = 50.0
            days    = days_since(first_seen)
            current = round(apply_decay(original, ioc_type, days), 1)
            rows.append({
                "type": ioc_type, "value": value, "feed": feed,
                "first_seen": first_seen, "days_old": days,
                "original_score": original, "current_score": current,
                "status": get_status(current),
            })
    return rows


def print_table(rows: list) -> None:
    print(f"\n{'─'*90}")
    print(f"  {'TYPE':<10} {'VALUE':<45} {'ORIGINAL':>8} {'CURRENT':>8} {'STATUS'}")
    print(f"{'─'*90}")
    for r in rows:
        val = r["value"][:43] + ".." if len(r["value"]) > 43 else r["value"]
        print(f"  {r['type']:<10} {val:<45} {r['original_score']:>8} {r['current_score']:>8} {r['status']}")
    print(f"{'─'*90}")
    active = [r for r in rows if r["status"] != "DECAYED"]
    print(f"\n  {len(active)} / {len(rows)} indicators still active\n")


def save_flagged_csv(rows: list, output_path: str) -> None:
    flagged = [r for r in rows if r["status"] != "DECAYED"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(flagged)
    print(f"  Saved {len(flagged)} active IOCs to {output_path}")


def save_chart(rows: list, chart_path: str) -> None:
    fig, ax = plt.subplots(figsize=(11, max(4, len(rows) * 0.6)))
    fig.patch.set_facecolor("#f8f9fc")
    ax.set_facecolor("#f8f9fc")
    for i, r in enumerate(rows):
        color = COLORS.get(r["type"], "#888899")
        ax.barh(i, r["current_score"], color=color, alpha=0.85, height=0.6)
        ax.text(r["current_score"] + 0.5, i, f"{r['current_score']}", va="center", fontsize=8)
    ax.axvline(x=80, color="#ef4444", linewidth=1, linestyle="--", alpha=0.7, label="Malicious (80)")
    ax.axvline(x=40, color="#f59e0b", linewidth=1, linestyle="--", alpha=0.7, label="Suspicious (40)")
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([f"{r['type'].upper()} — {r['value'][:35]}" for r in rows], fontsize=8)
    ax.set_xlabel("Current Reputation Score (after decay)", fontsize=10, color="#444")
    ax.set_title("IOC Current Scores After Time-Based Decay", fontsize=12, fontweight="bold", color="#1a1a2e", pad=12)
    ax.set_xlim(0, 105)
    ax.legend(loc="lower right", fontsize=9)
    for spine in ax.spines.values():
        spine.set_edgecolor("#ccccdd")
    ax.grid(axis="x", color="#ddddee", linewidth=0.6, linestyle="--")
    fig.text(0.5, 0.01, "Barber et al., Decaying Indicators of Compromise, arXiv:1803.11052, 2018",
             ha="center", fontsize=7, color="#aaaaaa", style="italic")
    plt.tight_layout(rect=[0, 0.03, 1, 1])
    plt.savefig(chart_path, dpi=150, bbox_inches="tight", facecolor="#f8f9fc")
    plt.close()
    print(f"  Chart saved to {chart_path}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Calculate IOC decay scores from a CSV file")
    parser.add_argument("--input",  required=True)
    parser.add_argument("--output", required=False)
    parser.add_argument("--chart",  required=False)
    args = parser.parse_args()
    rows = process(args.input)
    print_table(rows)
    if args.output:
        save_flagged_csv(rows, args.output)
    if args.chart:
        save_chart(rows, args.chart)