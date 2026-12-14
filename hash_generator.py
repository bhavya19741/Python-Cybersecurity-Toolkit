
import hashlib
import os

def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            while True:
                chunk = file.read(4096)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    except FileNotFoundError:
        print("Error: File not found.")
        return None

    except PermissionError:
        print("Error: Permission denied.")
        return None


def main():
    print("=" * 45)
    print("       SHA-256 FILE HASH GENERATOR")
    print("=" * 45)

    file_path = input("Enter file path: ").strip().strip('"')

    if not os.path.isfile(file_path):
        print("Invalid file path.")
        return

    file_hash = calculate_sha256(file_path)

    if file_hash:
        print("\nFile:", os.path.basename(file_path))
        print("SHA-256:", file_hash)
        print("\nFile hash generated successfully!")


if __name__ == "__main__":
    main()
