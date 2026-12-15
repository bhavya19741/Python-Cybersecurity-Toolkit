import hashlib
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from hash_generator import calculate_sha256
from log_analyzer import analyze_log
from password_checker import check_password
from port_scanner import scan_port


class ToolkitTests(unittest.TestCase):
    def test_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(b"abc")
            self.assertEqual(calculate_sha256(path), hashlib.sha256(b"abc").hexdigest())

    def test_missing_hash_file(self):
        with tempfile.TemporaryDirectory() as directory:
            with redirect_stderr(StringIO()):
                self.assertIsNone(calculate_sha256(Path(directory) / "missing"))

    def test_password_rules(self):
        for password, expected in [("abc", "Weak"), ("Example!12345", "Strong")]:
            with self.subTest(password=password):
                output = StringIO()
                with redirect_stdout(output):
                    check_password(password)
                self.assertIn(expected, output.getvalue())

    def test_log_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("Failed password from 192.0.2.1\n" * 3, encoding="utf-8")
            for threshold, expected in [(3, True), (4, False)]:
                output = StringIO()
                with redirect_stdout(output):
                    analyze_log(path, threshold)
                self.assertEqual("WARNING:" in output.getvalue(), expected)

    def test_local_listener(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with redirect_stdout(StringIO()):
                self.assertTrue(scan_port("127.0.0.1", listener.getsockname()[1], 1))


if __name__ == "__main__":
    unittest.main()

