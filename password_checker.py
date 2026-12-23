import getpass
import sys
import warnings


def check_password(password):
    checks = {
        "At least 12 characters": len(password) >= 12,
        "Contains uppercase letter": any(c.isupper() for c in password),
        "Contains lowercase letter": any(c.islower() for c in password),
        "Contains a number": any(c.isdecimal() for c in password),
        "Contains special character": any(
            c.isprintable() and not c.isspace() and not c.isalnum() for c in password
        )
    }

    score = sum(checks.values())

    print("\n===== PASSWORD SECURITY REPORT =====")

    for rule, passed in checks.items():
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {rule}")

    print("\nStrength assessment:")

    repeated = bool(password) and password in (password + password)[1:-1]
    if repeated:
        print("Weak (repeated pattern)")
    elif score <= 2:
        print("Weak")
    elif score <= 4:
        print("Moderate")
    else:
        print("Strong category coverage only. Predictability and reuse are not checked.")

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
