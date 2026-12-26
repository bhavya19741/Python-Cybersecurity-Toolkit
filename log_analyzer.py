
import sys
from pathlib import Path
from contextlib import nullcontext
import gzip
import zlib
import json
import re
from ipaddress import ip_address
import argparse
from collections import Counter

FAILED_KEYWORDS = [
    "failed password",
    "failed publickey",
    "failed keyboard-interactive",
    "authentication failure",
    "login failed",
    "invalid user"
]

FAILURE = re.compile(
    r"\b(?:" + "|".join(r"\s+".join(term.split()) for term in FAILED_KEYWORDS) + r")\b",
    re.IGNORECASE,
)

IP_PATTERN = re.compile(r"(?<![\w.:])[a-fA-F0-9:.]+(?![\w.:])")


def event_addresses(line):
    """Yield each normalized source once, including bracketed IPv6."""
    seen = set()
    for match in IP_PATTERN.finditer(line):
        token = match.group()
        if match.start() and line[match.start() - 1] == "[":
            suffix = line[match.end():match.end() + 12]
            if not suffix.startswith("]"):
                continue
            if suffix.startswith("]:"):
                port = re.match(r"^\]:([0-9]{1,5})(?![\w:])", suffix)
                if not port or int(port.group(1)) > 65535:
                    continue
        token = token.removesuffix(".")
        if token.count(":") == 1 and "." in token:
            host, port = token.split(":")
            if not port or (port.isdecimal() and len(port) <= 5 and int(port) <= 65535):
                token = host
        try:
            address = ip_address(token)
        except ValueError:
            continue
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address not in seen:
            seen.add(address)
            yield str(address)


def source_addresses(value):
    match = re.fullmatch(r"(?:\[([a-fA-F0-9:.]+)\]|([0-9.]+))(?::([0-9]{1,5}))?", value)
    if match:
        bracketed, plain, port = match.groups()
        if port and int(port) > 65535:
            return []
        value = bracketed or plain
    elif not re.fullmatch(r"[a-fA-F0-9:.]+", value):
        return []
    try:
        address = ip_address(value)
    except ValueError:
        return []
    return [str(getattr(address, "ipv4_mapped", None) or address)]


def analyze_log(file_path, threshold, summary=False, fail_on_alert=False, source_field=None, require_source=False, require_data=False):
    has_data = False
    unparsed = 0
    failed_attempts = 0
    ip_counter = Counter()

    try:
        opener = gzip.open if str(file_path).lower().endswith(".gz") else open
        if opener is gzip.open and Path(file_path).stat().st_size == 0:
            raise ValueError("Missing gzip header")
        stream = (nullcontext(sys.stdin.buffer) if file_path == "-" else
                  opener(file_path, "rb"))
        with stream as file:

            limit = 1024 * 1024
            while True:
                raw = file.readline(limit + 1)
                if not raw:
                    break
                if len(raw) > limit:
                    raise ValueError("Log line too long")
                line = raw.decode("utf-8") if isinstance(raw, bytes) else raw
                if line.strip():
                    has_data = True
                if FAILURE.search(line):
                    failed_attempts += 1

                    if source_field:
                        fields = re.findall(r"(?:^|\s)" + re.escape(source_field) + r"=(\S*)", line)
                        addresses = source_addresses(fields[0]) if len(fields) == 1 else []
                        if len(addresses) != 1:
                            addresses = []
                    else:
                        addresses = list(event_addresses(line))
                    if not addresses:
                        unparsed += 1
                    ip_counter.update(addresses)

        if require_data and not has_data:
            print("No nonblank log records.", file=sys.stderr)
            return 2
        if require_source and unparsed:
            print("Missing source on one or more failure lines.", file=sys.stderr)
            return 2
        status = int(fail_on_alert and any(n >= threshold for n in ip_counter.values()))
        if summary:
            print(json.dumps({
                "failed_lines": failed_attempts,
                "without_address": unparsed,
                "distinct_addresses": len(ip_counter),
                "flagged_addresses": sum(n >= threshold for n in ip_counter.values()),
            }))
            return status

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

        return status
    except (ValueError, OSError, EOFError, zlib.error):
        print("Error: Unable to read log file.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyze logs for suspicious login activity."
    )

    parser.add_argument("file", help="Log path or - for standard input")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts required to flag an IP (default: 5)"
    )

    parser.add_argument("--summary", action="store_true", help="Print counts without IP addresses")
    parser.add_argument("--fail-on-alert", action="store_true", help="Exit 1 for flagged addresses")
    parser.add_argument("--source-field", choices=("rhost", "src"), help="Read only this source field")
    parser.add_argument("--require-source", action="store_true",
                        help="Exit 2 if any failure lacks an attributable address")
    parser.add_argument("--require-data", action="store_true", help="Reject empty or blank logs")
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("Threshold must be at least 1.")

    raise SystemExit(analyze_log(args.file, args.threshold, args.summary, args.fail_on_alert, args.source_field, args.require_source, args.require_data))
