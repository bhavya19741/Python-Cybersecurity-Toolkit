"""Print or verify a file's SHA-256 checksum locally."""

import argparse
import hashlib
from pathlib import Path
import re
import sys


def calculate_sha256(file_path):
    try:
        with open(file_path, "rb") as source:
            return hashlib.file_digest(source, "sha256").hexdigest()
    except OSError as error:
        print(f"Cannot read file: {error.strerror}", file=sys.stderr)
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", help="file path or - for binary standard input")
    parser.add_argument("--check", metavar="SHA256", help="expected 64-digit hex digest")
    args = parser.parse_args()
    if args.check is not None:
        if args.file is None:
            parser.error("--check requires a file")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", args.check):
            parser.error("expected 64 hexadecimal characters")

    path = Path(args.file) if args.file is not None else None
    if path is None:
        try:
            path = Path(input("Enter file path: ").strip().strip('"'))
        except EOFError:
            parser.error("missing file")
    if args.file == "-":
        try:
            digest = hashlib.file_digest(sys.stdin.buffer, "sha256").hexdigest()
        except OSError:
            parser.error("cannot read standard input")
    else:
        if not path.is_file():
            parser.error("expected a regular file")
        digest = calculate_sha256(path)
    if digest is None:
        return 2
    if args.check is None:
        print(digest)
    elif digest != args.check.lower():
        print("SHA-256 mismatch", file=sys.stderr)
        return 1
    else:
        print("SHA-256 verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
