
import re
import getpass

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


if __name__ == "__main__":
    print("Python Cybersecurity Toolkit")
    password = getpass.getpass("Enter password to check: ")
    check_password(password)
