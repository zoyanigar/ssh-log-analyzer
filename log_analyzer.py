#!/usr/bin/env python3
"""SSH Log Analyzer - flags suspicious activity in Linux auth.log files
and tags each finding with a MITRE ATT&CK technique."""

import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta

# Matches lines like:
# Dec 10 03:12:45 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 4444 ssh2
LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<status>Failed|Accepted)\s+(?:password|publickey)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)"
)


def parse_log(path, year):
    """Read the log file and return a list of login events."""
    events = []
    with open(path, errors="ignore") as f:
        for line in f:
            m = LINE_RE.search(line)
            if not m:
                continue
            ts = " ".join(m["ts"].split())  # fix double spaces in "Dec  5"
            when = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
            events.append({
                "time": when,
                "status": m["status"].lower(),  # "failed" or "accepted"
                "user": m["user"],
                "ip": m["ip"],
            })
    return sorted(events, key=lambda e: e["time"])


def detect(events, threshold, window_min, work_start, work_end):
    """Run all detections and return a list of findings."""
    findings = []
    window = timedelta(minutes=window_min)

    fails_by_ip = defaultdict(list)
    for e in events:
        if e["status"] == "failed":
            fails_by_ip[e["ip"]].append(e)

    # 1) Brute force: many failures from one IP inside a short window
    for ip, fails in fails_by_ip.items():
        start = 0
        for end in range(len(fails)):
            while fails[end]["time"] - fails[start]["time"] > window:
                start += 1
            if end - start + 1 >= threshold:
                findings.append({
                    "severity": "HIGH",
                    "technique": "T1110 Brute Force",
                    "ip": ip,
                    "detail": f"{len(fails)} failed logins, "
                              f"{threshold}+ within {window_min} min",
                    "time": str(fails[start]["time"]),
                })
                break

        # 2) Password spraying / user enumeration: many different usernames
        users = {f["user"] for f in fails}
        if len(users) >= 5:
            findings.append({
                "severity": "MEDIUM",
                "technique": "T1110.003 Password Spraying",
                "ip": ip,
                "detail": f"tried {len(users)} different usernames",
                "time": str(fails[0]["time"]),
            })

    for e in events:
        if e["status"] != "accepted":
            continue

        # 3) Success after failures: the attacker may have gotten in
        prior = [f for f in fails_by_ip.get(e["ip"], []) if f["time"] < e["time"]]
        if len(prior) >= threshold:
            findings.append({
                "severity": "CRITICAL",
                "technique": "T1078 Valid Accounts",
                "ip": e["ip"],
                "detail": f"successful login as '{e['user']}' after "
                          f"{len(prior)} failures - possible compromise",
                "time": str(e["time"]),
            })

        # 4) Off-hours login
        if not (work_start <= e["time"].hour < work_end):
            findings.append({
                "severity": "LOW",
                "technique": "T1078 Valid Accounts",
                "ip": e["ip"],
                "detail": f"login as '{e['user']}' outside "
                          f"{work_start}:00-{work_end}:00",
                "time": str(e["time"]),
            })
    return findings


def print_report(findings, total_events):
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["time"]))
    print(f"\nParsed {total_events} SSH events, {len(findings)} findings\n")
    print("=" * 70)
    for f in findings:
        print(f"[{f['severity']}] {f['technique']}")
        print(f"   IP: {f['ip']}  |  Time: {f['time']}")
        print(f"   {f['detail']}\n")


def main():
    p = argparse.ArgumentParser(description="Detect suspicious SSH activity in auth.log")
    p.add_argument("logfile", help="path to auth.log")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as brute force")
    p.add_argument("--window", type=int, default=10, help="time window in minutes")
    p.add_argument("--work-start", type=int, default=8, help="work day start hour (0-23)")
    p.add_argument("--work-end", type=int, default=18, help="work day end hour (0-23)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log (auth.log has none)")
    p.add_argument("--json", help="also save findings to this JSON file")
    args = p.parse_args()

    events = parse_log(args.logfile, args.year)
    findings = detect(events, args.threshold, args.window, args.work_start, args.work_end)
    print_report(findings, len(events))

    if args.json:
        with open(args.json, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"Saved findings to {args.json}")


if __name__ == "__main__":
    main()
