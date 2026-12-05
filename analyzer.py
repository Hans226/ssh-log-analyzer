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

if __name__ == "__main__":
    failed, accepted = parse_log("sample_auth.log")
    print(dict(failed))
    print(dict(accepted))