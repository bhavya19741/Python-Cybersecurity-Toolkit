
import socket
import argparse
from datetime import datetime

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP Alternative"
}


def scan_port(target, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))

            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                print(f"[OPEN] Port {port} - {service}")
                return True

    except socket.gaierror:
        print("Error: Unable to resolve hostname.")
        return None

    except OSError as error:
        print(f"Network error: {error}")
        return None

    return False


def main():
    parser = argparse.ArgumentParser(
        description="Basic TCP Port Scanner for authorized testing."
    )

    parser.add_argument("target", help="Target hostname or IP address")
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--end", type=int, default=1024)
    parser.add_argument("--timeout", type=float, default=0.5)

    args = parser.parse_args()

    if not (1 <= args.start <= args.end <= 65535):
        parser.error("Ports must be between 1 and 65535.")

    if not (0.1 <= args.timeout <= 5):
        parser.error("Timeout must be between 0.1 and 5 seconds.")

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print("Error: Invalid hostname or IP address.")
        return

    print("=" * 45)
    print("          PYTHON TCP PORT SCANNER")
    print("=" * 45)
    print("Target:", args.target)
    print("Resolved IP:", target_ip)
    print("Started:", datetime.now())
    print("-" * 45)

    open_ports = []

    for port in range(args.start, args.end + 1):
        result = scan_port(target_ip, port, args.timeout)

        if result is True:
            open_ports.append(port)

        if result is None:
            break

    print("-" * 45)
    print("Scan completed.")
    print("Open ports found:", len(open_ports))
    print("Open ports:", open_ports)


if __name__ == "__main__":
    main()
