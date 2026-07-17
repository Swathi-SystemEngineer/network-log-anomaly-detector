"""Find suspicious patterns in a CSV of network events."""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from pathlib import Path


def analyze(path: Path) -> list[str]:
    with path.open(encoding="utf-8", newline="") as file:
        events = list(csv.DictReader(file))

    alerts: list[str] = []
    failed_ips = Counter(
        event["source_ip"] for event in events if event["status"] == "failed"
    )
    for source_ip, count in failed_ips.items():
        if count >= 3:
            alerts.append(f"HIGH: {count} failed events from {source_ip}")

    dns_errors = sum(event["event_type"] == "dns_error" for event in events)
    if dns_errors >= 2:
        alerts.append(f"MEDIUM: {dns_errors} DNS resolution errors detected")

    vpn_drops = sum(event["event_type"] == "vpn_disconnect" for event in events)
    if vpn_drops >= 2:
        alerts.append(f"MEDIUM: {vpn_drops} VPN disconnect events detected")

    for event in events:
        if event["severity"] == "critical":
            alerts.append(
                f"CRITICAL: {event['event_type']} at {event['timestamp']} "
                f"from {event['source_ip']}"
            )
    return alerts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path)
    args = parser.parse_args()
    alerts = analyze(args.csv_file)
    print(f"Network anomaly report: {len(alerts)} alert(s)")
    for alert in alerts:
        print(f"- {alert}")
    if not alerts:
        print("- No configured anomaly thresholds were exceeded.")


if __name__ == "__main__":
    main()
