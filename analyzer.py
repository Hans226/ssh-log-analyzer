#!/usr/bin/env python3
"""SSH log analyzer - detects brute-force attempts in auth.log."""
import re
from collections import defaultdict

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
FAILED_RE = re.compile(rf"Failed password for (?:invalid user )?(?P<user>\S+) from {IP}")
ACCEPTED_RE = re.compile(rf"Accepted \w+ for (?P<user>\S+) from {IP}")


def parse_log(path):
    """Return two dicts: ip -> failed usernames, ip -> accepted usernames."""
    failed = defaultdict(list)
    accepted = defaultdict(list)
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            match = FAILED_RE.search(line)
            if match:
                failed[match["ip"]].append(match["user"])
                continue
            match = ACCEPTED_RE.search(line)
            if match:
                accepted[match["ip"]].append(match["user"])
    return failed, accepted

def find_brute_force(failed, threshold):
    """Return IPs with at least `threshold` failed logins."""
    return {ip: users for ip, users in failed.items() if len(users) >= threshold}

def find_possible_compromise(brute_force_ips, accepted):
    """IPs that failed many times and then logged in successfully."""
    return [ip for ip in brute_force_ips if ip in accepted]

import argparse


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts.")
    parser.add_argument("logfile", help="path to auth.log")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="failed logins to flag an IP (default: 5)")
    args = parser.parse_args()

    failed, accepted = parse_log(args.logfile)
    suspicious = find_brute_force(failed, args.threshold)

    print("=== SSH log analysis ===")
    print(f"Suspicious IPs (>= {args.threshold} failed logins):")
    if not suspicious:
        print("  none found")
    for ip, users in suspicious.items():
        tried = ", ".join(sorted(set(users)))
        print(f"  {ip}  failed: {len(users)}  users tried: {tried}")

    for ip in find_possible_compromise(suspicious, accepted):
        print(f"[!] {ip} logged in successfully after failed attempts - possible compromise!")


if __name__ == "__main__":
    main()