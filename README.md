# ssh-log-analyzer

Python tool that analyzes SSH authentication logs (`auth.log`) and detects brute-force attempts.

## Features
- Counts failed SSH logins per IP address
- Flags IPs above a configurable threshold
- Detects successful logins from IPs that previously failed many times (possible compromise)

## Usage
```bash
python analyzer.py sample_auth.log
python analyzer.py /var/log/auth.log --threshold 10
```

## Example output
=== SSH log analysis ===
Suspicious IPs (>= 5 failed logins):
  203.0.113.45  failed: 6  users tried: admin, root, test, ubuntu
[!] 203.0.113.45 logged in successfully after failed attempts - possible compromise!

## MITRE ATT&CK
Detects behavior related to [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/).

## What I learned
- Parsing logs with regular expressions
- How SSH brute-force attacks look in logs
- Basic detection logic used in SOC work

## Ideas for improvement
- Check the order of events (success *after* failures)
- Time-window detection (e.g. 5 failures within 1 minute)
- Export report to CSV/JSON
- Support for Windows Event Log (Event ID 4625)