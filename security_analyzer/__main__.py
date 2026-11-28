import argparse
import json
from pathlib import Path

from .analyzer import load_events, detect_alerts, summarize


DEFAULT_FILE = "data/sample_logins.csv"
DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW = 5


# Configure command-line arguments
def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze synthetic authentication logs"
    )

    parser.add_argument(
        "--file",
        default=DEFAULT_FILE,
        help="Path to the authentication CSV file",
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help="Minimum number of failed login attempts",
    )

    parser.add_argument(
        "--window",
        type=int,
        default=DEFAULT_WINDOW,
        help="Detection window in minutes",
    )

    parser.add_argument(
        "--output",
        default=None,
        help="Optional JSON report file",
    )

    return parser.parse_args()


# Display analysis results in the terminal
def print_report(report: dict):
    print(
        f"Events: {report['total']} | "
        f"Successful: {report['success']} | "
        f"Failed: {report['failure']} | "
        f"Alerts: {report['alerts']}"
    )

    top_ips = ", ".join(
        f"{item['ip']} ({item['count']})"
        for item in report["top_ips"]
    )

    print(f"Top IPs: {top_ips}")

    for alert in report["alert_details"]:
        print(
            f"[{alert['severity']}] "
            f"{alert['ip_address']} — "
            f"{alert['details']} at "
            f"{alert['timestamp']}"
        )

        print(
            f"  Possible false positive: "
            f"{alert['false_positive_note']}"
        )


# Export analysis results as JSON
def save_report(report: dict, output_path: str):
    Path(output_path).write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(f"Report saved to {output_path}")


def main():
    args = parse_arguments()

    try:
        events = load_events(args.file)

        alerts = detect_alerts(
            events,
            threshold=args.threshold,
            window_minutes=args.window,
        )

        report = summarize(events, alerts)

        print_report(report)

        if args.output:
            save_report(report, args.output)

    except (OSError, ValueError) as error:
        raise SystemExit(f"Error: {error}") from None


if __name__ == "__main__":
    main()