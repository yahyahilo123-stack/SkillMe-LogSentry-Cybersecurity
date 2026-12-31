import re
import ipaddress


def parse_linux_line(line):
    pattern = (
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
        r"(\S+) sshd\[\d+\]: "
        r"(Failed|Accepted) password for (\S+) "
        r"from ([\d.]+) port (\d+) ssh2$"
    )

    match = re.match(pattern, line.strip())

    if not match:
        return None

    timestamp, hostname, result, username, ip, port = match.groups()

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "status": result.lower(),
        "username": username,
        "ip": ip,
        "port": int(port)
    }
def read_linux_log_file(file_path):
    records = []
    malformed = 0

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            record = parse_linux_line(line)

            if record is None:
                malformed += 1
            else:
                records.append(record)

    return records, malformed
from datetime import datetime, timedelta


def detect_linux_alerts(records, threshold=5, window_minutes=2):
    alerts = []

    failed_records = [
        record for record in records
        if record["status"] == "failed"
    ]

    ip_groups = {}

    for record in failed_records:
        ip_groups.setdefault(record["ip"], []).append(record)

    for ip, events in ip_groups.items():
        events.sort(
            key=lambda event: datetime.strptime(
                event["timestamp"],
                "%b %d %H:%M:%S"
            )
        )

        for index, event in enumerate(events):
            start_time = datetime.strptime(
                event["timestamp"],
                "%b %d %H:%M:%S"
            )

            matching_events = []

            for candidate in events[index:]:
                event_time = datetime.strptime(
                    candidate["timestamp"],
                    "%b %d %H:%M:%S"
                )

                if event_time - start_time <= timedelta(
                    minutes=window_minutes
                ):
                    matching_events.append(candidate)

            if len(matching_events) >= threshold:
                alerts.append({
                    "time": event["timestamp"],
                    "ip": ip,
                    "user": matching_events[-1]["username"],
                    "count": len(matching_events),
                    "rule_name": "repeated_failed_logins"
                })
                break

    return alerts
import csv
import json


def export_alerts(alerts):
    fields = ["time", "ip", "user", "count", "rule_name"]

    # Export to CSV
    with open("alerts.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    # Export to JSON
    with open("alerts.json", "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    print("Alerts exported successfully!")
def read_linux_log_file(file_path):
    records = []
    malformed = 0

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue

                record = parse_linux_line(line)

                if record is None:
                    malformed += 1
                else:
                    records.append(record)

    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        return [], 0

    except PermissionError:
        print(f"Error: Permission denied: {file_path}")
        return [], 0

    except UnicodeDecodeError:
        print(f"Error: File contains unreadable text: {file_path}")
        return [], 0

    if not records and malformed == 0:
        print("Notice: The log file is empty.")

    if malformed:
        print(f"Warning: {malformed} malformed record(s) skipped.")

    return records, malformed
def print_summary(records, alerts, malformed):
    failed = sum(
        1 for record in records
        if record["status"] == "failed"
    )

    successful = sum(
        1 for record in records
        if record["status"] == "accepted"
    )

    print("\n========== LOGSENTRY REPORT ==========")
    print(f"Total valid records : {len(records)}")
    print(f"Failed logins       : {failed}")
    print(f"Successful logins   : {successful}")
    print(f"Malformed records   : {malformed}")
    print(f"Security alerts     : {len(alerts)}")

    print("\nDetected Alerts")
    print("-" * 75)

    for alert in alerts:
        print(
            f"Time: {alert['time']} | "
            f"IP: {alert['ip']} | "
            f"User: {alert['user']} | "
            f"Count: {alert['count']} | "
            f"Rule: {alert['rule_name']}"
        )

    print("=" * 75)
import argparse


def main():
    parser = argparse.ArgumentParser(
        description="LogSentry Linux Authentication Log Analyzer"
    )

    parser.add_argument(
        "--format",
        choices=["linux"],
        default="linux"
    )

    parser.add_argument(
        "--file",
        required=True
    )

    args = parser.parse_args()

    records, malformed = read_linux_log_file(args.file)

    alerts = detect_linux_alerts(records)

    print_summary(records, alerts, malformed)

    export_alerts(alerts)


if __name__ == "__main__":
    main()
