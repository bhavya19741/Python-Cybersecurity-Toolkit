
import re
from ipaddress import IPv4Address
import argparse
from collections import Counter

FAILED_KEYWORDS = [
    "failed password",
    "authentication failure",
    "login failed",
    "invalid user"
]

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


def event_addresses(line):
    """Count a valid IPv4 address at most once per log entry."""
    for candidate in dict.fromkeys(IP_PATTERN.findall(line)):
        try:
            yield str(IPv4Address(candidate))
        except ValueError:
            continue


def analyze_log(file_path, threshold):
    failed_attempts = 0
    ip_counter = Counter()

    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as file:

            for line_number, line in enumerate(file, start=1):
                lower_line = line.lower()

                if any(keyword in lower_line for keyword in FAILED_KEYWORDS):
                    failed_attempts += 1

                    ip_counter.update(event_addresses(line))

        print("\n===== SECURITY LOG ANALYSIS =====")
        print("Total failed login events:", failed_attempts)

        print("\nFailed attempts by IP:")

        if not ip_counter:
            print("No IP addresses found in matching events.")

        for ip, count in ip_counter.most_common():
            print(f"{ip}: {count} failed attempts")

            if count >= threshold:
                print("  WARNING: Repeated failed login activity detected!")

        print("\nAnalysis completed.")

    except FileNotFoundError:
        print("Error: Log file not found.")

    except PermissionError:
        print("Error: Permission denied.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyze logs for suspicious login activity."
    )

    parser.add_argument("file", help="Path to the log file")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts required to flag an IP (default: 5)"
    )

    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("Threshold must be at least 1.")

    analyze_log(args.file, args.threshold)
