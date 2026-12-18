#!/usr/bin/env python3
"""Parse Linux-style authentication logs for repeated failed SSH logins."""
import argparse
import csv
import re
from collections import Counter
from pathlib import Path

FAILED_PATTERNS = (
    re.compile(r"Failed password .* from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"Invalid user .* from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"),
)

def analyze(path: Path):
    counts = Counter()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        for pattern in FAILED_PATTERNS:
            match = pattern.search(line)
            if match:
                counts[match.group("ip")] += 1
                break
    return counts

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path, help="Path to an authorized auth.log file")
    parser.add_argument("--threshold", type=int, default=3, help="Flag IPs with at least this many failures")
    parser.add_argument("--csv", type=Path, default=Path("failed_login_report.csv"))
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if not args.logfile.is_file():
        parser.error(f"File not found: {args.logfile}")

    counts = analyze(args.logfile)
    flagged = [(ip, count) for ip, count in counts.most_common() if count >= args.threshold]

    print(f"Failed-login source IPs found: {len(counts)}")
    if not flagged:
        print("No IP reached the configured threshold.")
    for ip, count in flagged:
        print(f"[ALERT] {ip}: {count} failed attempts")

    with args.csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["source_ip", "failed_attempts", "flagged"])
        for ip, count in counts.most_common():
            writer.writerow([ip, count, count >= args.threshold])
    print(f"CSV report saved to: {args.csv.resolve()}")

if __name__ == "__main__":
    main()
