"""LogSentry: parse authentication logs and detect brute-force logins."""
import argparse
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Detection settings: change them here
THRESHOLD = 5         # failures needed to raise a flag
WINDOW_MINUTES = 2    # time window for those failures
SPRAY_USERS = 4       # different usernames from one IP (password spraying)

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_line(line):
    """Return a dictionary for a valid line, or None."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    entry = match.groupdict()
    try:
        ipaddress.ip_address(entry["ip"])
        entry["timestamp"] = datetime.strptime(
            entry["timestamp"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return entry


def parse_log_file(file_path):
    entries, malformed = [], 0
    with open(file_path, encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            entry = parse_line(line)
            if entry:
                entries.append(entry)
            else:
                malformed += 1
    return entries, malformed


def failures_by(entries, field):
    """Group failed logins by 'ip' or 'username', sorted by time."""
    groups = defaultdict(list)
    for entry in sorted(entries, key=lambda e: e["timestamp"]):
        if entry["status"] == "FAILED":
            groups[entry[field]].append(entry)
    return groups


def detect_brute_force(entries, field="ip", threshold=THRESHOLD,
                       window_minutes=WINDOW_MINUTES):
    """Return {value: most failures in one window} for flagged values."""
    window = timedelta(minutes=window_minutes)
    flagged = {}
    for key, events in failures_by(entries, field).items():
        start = 0
        for end, event in enumerate(events):
            while event["timestamp"] - events[start]["timestamp"] > window:
                start += 1
            count = end - start + 1
            if count >= threshold:
                flagged[key] = max(count, flagged.get(key, 0))
    return flagged


def detect_spraying(entries, min_users=SPRAY_USERS,
                    window_minutes=WINDOW_MINUTES):
    """Return IPs that fail against many usernames within the window."""
    window = timedelta(minutes=window_minutes)
    flagged = {}
    for ip, events in failures_by(entries, "ip").items():
        start = 0
        for end, event in enumerate(events):
            while event["timestamp"] - events[start]["timestamp"] > window:
                start += 1
            users = {e["username"] for e in events[start:end + 1]}
            if len(users) >= min_users:
                flagged[ip] = max(len(users), flagged.get(ip, 0))
    return flagged


def main():
    parser = argparse.ArgumentParser(
        description="Analyze fictional authentication logs.")
    parser.add_argument("log_file", nargs="?", default="sample_auth.log")
    args = parser.parse_args()

    try:
        entries, malformed = parse_log_file(args.log_file)
    except FileNotFoundError:
        raise SystemExit(f"File not found: {args.log_file}")

    statuses = Counter(e["status"] for e in entries)
    print("--- Log Summary ---")
    print(f"Valid parsed lines: {len(entries)}")
    print(f"Successful logins: {statuses['SUCCESS']}")
    print(f"Failed logins: {statuses['FAILED']}")
    print(f"Malformed lines: {malformed}")
    print(f"Total lines read: {len(entries) + malformed}")

    for field, label in (("ip", "IPs"), ("username", "users")):
        counts = Counter(e[field] for e in entries if e["status"] == "FAILED")
        print(f"\nTop 5 {label} by failed logins:")
        for key, count in counts.most_common(5):
            print(f"  {key}: {count}")

    print(f"\n--- Alerts ({THRESHOLD}+ failures in {WINDOW_MINUTES} min) ---")
    alerts = 0
    for field in ("ip", "username"):
        for key, count in detect_brute_force(entries, field).items():
            print(f"BRUTE FORCE: {field} {key} ({count} failures)")
            alerts += 1
    for ip, count in detect_spraying(entries).items():
        print(f"PASSWORD SPRAYING: ip {ip} ({count} usernames)")
        alerts += 1
    if not alerts:
        print("No suspicious activity found.")


if __name__ == "__main__":
    main()