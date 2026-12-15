import re
import getpass
import sys
import warnings


def check_password(password):
    checks = {
        "At least 12 characters": len(password) >= 12,
        "Contains uppercase letter": bool(re.search(r"[A-Z]", password)),
        "Contains lowercase letter": bool(re.search(r"[a-z]", password)),
        "Contains a number": bool(re.search(r"\d", password)),
        "Contains special character": bool(
            re.search(r"[^A-Za-z0-9]", password)
        )
    }

    score = sum(checks.values())

    print("\n===== PASSWORD SECURITY REPORT =====")

    for rule, passed in checks.items():
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {rule}")

    print("\nStrength assessment:")

    if score <= 2:
        print("Weak")
    elif score <= 4:
        print("Moderate")
    else:
        print("Strong")

    print("\nRemember: A long, unique password is essential.")
    print("Use a password manager and enable MFA.")


def main():
    # getpass can fall back to visible input when terminal control fails.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Enter a synthetic password to check: ")
    except (getpass.GetPassWarning, OSError, EOFError):
        print("Hidden input unavailable. Use an interactive terminal.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    check_password(password)
    return 0


if __name__ == "__main__":
    sys.exit(main())
