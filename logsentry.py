"""LogSentry: analyze standard and Linux authentication logs."""

import argparse
import csv
import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

THRESHOLD = 5
WINDOW_MINUTES = 2
SPRAY_USERS = 4
FIELDS = ["time", "ip", "user", "count", "rule_name"]
IGNORED = "ignored"  # a normal log line that is not a login attempt

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

# Timestamp can be "Dec 31 11:55:00" or "2026-12-31T11:55:00.123+03:00"
SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}T\S+) (?P<hostname>\S+) (?P<message>.+)$"
)

LOGIN_PATTERN = re.compile(
    r"^sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<username>.*) from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)


def parse_line(line):
    """Parse the standard LogSentry format."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    entry = match.groupdict()
    try:
        ipaddress.ip_address(entry["ip"])
        entry["timestamp"] = datetime.strptime(
            entry["timestamp"], "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None
    return entry


def parse_linux_time(text):
    """Parse both Linux timestamp styles."""
    if "T" in text:
        return datetime.fromisoformat(
            text.replace("Z", "+00:00")
        ).replace(tzinfo=None)

    # Old style has no year: a date in the future belongs to last year
    now = datetime.now()
    parsed = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    if parsed > now + timedelta(days=1):
        parsed = parsed.replace(year=now.year - 1)
    return parsed


def parse_linux_line(line):
    """Parse a Linux SSH log line: an entry, IGNORED, or None if malformed."""
    line_match = SYSLOG_PATTERN.match(line.strip())
    if not line_match:
        return None

    login = LOGIN_PATTERN.match(line_match["message"])
    if not login:
        return IGNORED

    entry = login.groupdict()
    try:
        ipaddress.ip_address(entry["ip"])
        entry["timestamp"] = parse_linux_time(line_match["timestamp"])
        entry["port"] = int(entry["port"])
    except ValueError:
        return None

    entry["hostname"] = line_match["hostname"]
    entry["status"] = (
        "FAILED" if entry.pop("result") == "Failed" else "SUCCESS"
    )
    return entry


def read_log_file(file_path, log_format):
    """Read either supported log format."""
    entries = []
    malformed = 0
    total = 0
    parse_function = (
        parse_line if log_format == "standard" else parse_linux_line
    )

    try:
        # errors="replace" keeps one bad byte from stopping the whole run
        with open(file_path, encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                if not line.strip():
                    continue
                total += 1
                entry = parse_function(line)
                if entry is None:
                    malformed += 1
                elif entry != IGNORED:
                    entries.append(entry)
    except FileNotFoundError:
        raise SystemExit(f"Error: File not found: {file_path}")
    except PermissionError:
        raise SystemExit(f"Error: Permission denied: {file_path}")
    except IsADirectoryError:
        raise SystemExit(f"Error: This is a folder, not a file: {file_path}")

    if total == 0:
        raise SystemExit(f"Error: File is empty: {file_path}")
    if malformed == total:
        raise SystemExit("Error: No readable lines. Is --format correct?")

    return entries, malformed


def parse_log_file(file_path):
    """Keep the original Week 1/2 parser interface."""
    return read_log_file(file_path, "standard")


def failures_by(entries, field):
    """Group failed logins by IP or username, oldest
first."""
    groups = defaultdict(list)
    for entry in sorted(entries, key=lambda e: e["timestamp"]):
        if entry["status"] == "FAILED":
            groups[entry[field]].append(entry)
    return groups

def unique_users(events):
    """Count distinct usernames in a group of events."""
    return len({event["username"] for event in events})

def largest_burst(events, window_minutes, score):
    """Return the time window with the highest score."""
    window = timedelta(minutes=window_minutes)
    start, best = 0, []
    for end, event in enumerate(events):
        while event["timestamp"] - events[start]["timestamp"] > window:
            start += 1
        current = events[start:end + 1]
        if score(current) > score(best):
            best = current
    return best


def detect_brute_force(
    entries, field="ip", threshold=THRESHOLD,
    window_minutes=WINDOW_MINUTES
):
    """Return {key: number of failures} for flagged values."""
    flagged = {}

    for key, events in failures_by(entries, field).items():
        burst = largest_burst(events, window_minutes, len)

        if len(burst) >= threshold:
            flagged[key] = len(burst)

    return flagged

def detect_spraying(
    entries, min_users=SPRAY_USERS, window_minutes=WINDOW_MINUTES
):
    """Return {ip: number of distinct usernames} for flagged IPs."""
    flagged = {}

    for ip, events in failures_by(entries, "ip").items():
        burst = largest_burst(events, window_minutes, unique_users)

        if unique_users(burst) >= min_users:
            flagged[ip] = unique_users(burst)

    return flagged

def make_alert(events, count, rule_name):
    return {
        "time": events[0]["timestamp"].isoformat(),
        "ip": ";".join(sorted({e["ip"] for e in events})),
        "user": ";".join(sorted({e["username"] for e in events})),
        "count": count,
        "rule_name": rule_name,
    }


def build_alerts(entries):
    """Create a consistent alert report."""
    alerts = []

    for field in ("ip", "username"):
        groups = failures_by(entries, field)

        for key, count in detect_brute_force(entries, field).items():
            events = largest_burst(
                groups[key], WINDOW_MINUTES, len
            )
            alerts.append(
                make_alert(
                    events, count, f"brute_force_by_{field}"
                )
            )

    groups = failures_by(entries, "ip")

    for ip, count in detect_spraying(entries).items():
        events = largest_burst(
            groups[ip], WINDOW_MINUTES, unique_users
        )
        alerts.append(
            make_alert(events, count, "password_spraying")
        )

    return alerts

def csv_safe(value):
    """Stop spreadsheets treating attacker-chosen text as a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def export_alerts(alerts):
    """Export detected alerts to CSV and JSON."""
    try:
        with open("alerts.csv", "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=FIELDS)
            writer.writeheader()
            for alert in alerts:
                writer.writerow({k: csv_safe(v) for k, v in alert.items()})
        with open("alerts.json", "w", encoding="utf-8") as file:
            json.dump(alerts, file, indent=4)
    except OSError as error:
        raise SystemExit(f"Error: Could not save reports: {error}")

    print("\nReports saved: alerts.csv and alerts.json")


def print_table(alerts):
    widths = {
        f: max([len(f)] + [len(str(a[f])) for a in alerts]) for f in FIELDS
    }
    print("  ".join(f.upper().ljust(widths[f]) for f in FIELDS))
    print("  ".join("-" * widths[f] for f in FIELDS))
    for alert in alerts:
        print("  ".join(str(alert[f]).ljust(widths[f]) for f in FIELDS))


def print_summary(entries, alerts, malformed):
    """Print the analysis summary."""
    statuses = Counter(entry["status"] for entry in entries)

    print("\n========== LOGSENTRY REPORT ==========")
    print(f"Total login records : {len(entries)}")
    print(f"Failed logins       : {statuses['FAILED']}")
    print(f"Successful logins   : {statuses['SUCCESS']}")
    print(f"Malformed records   : {malformed}")
    print(f"Security alerts     : {len(alerts)}\n")

    if alerts:
        print_table(alerts)
    else:
        print("No suspicious activity found.")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze standard or Linux authentication logs."
    )
    parser.add_argument(
        "--format", choices=["standard", "linux"], default="standard"
    )
    parser.add_argument("--file", help="Path to the authentication log file")
    args = parser.parse_args()

    if args.file is None:
        args.file = (
            "sample_auth.log" if args.format == "standard"
            else "linux_auth.log"
        )

    entries, malformed = read_log_file(args.file, args.format)
    alerts = build_alerts(entries)
    print_summary(entries, alerts, malformed)
    export_alerts(alerts)


if __name__ == "__main__":
    main()
