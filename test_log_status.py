import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class LogStatus(unittest.TestCase):
    def test_read_status(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            for expected in (2, 0):
                result = subprocess.run([sys.executable, "log_analyzer.py", str(path)], capture_output=True)
                self.assertEqual(result.returncode, expected)
                path.touch()

    def test_threshold_status(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text("login failed 192.0.2.5\n" * 2)
            for flags, status in [([], 0), (["--fail-on-alert"], 1),
                                  (["--fail-on-alert", "--summary"], 1)]:
                run = subprocess.run([sys.executable, "log_analyzer.py", str(path),
                                      "--threshold", "2", *flags], capture_output=True)
                self.assertEqual(run.returncode, status)

    def test_stream_summary(self):
        import json
        run = subprocess.run([sys.executable, "log_analyzer.py", "-", "--summary"],
                             input=b"login failed 192.0.2.5\n", capture_output=True, check=True)
        self.assertEqual(json.loads(run.stdout)["failed_lines"], 1)
        self.assertNotIn(b"192.0.2.5", run.stdout)

    def test_invalid_bytes_after_valid_line(self):
        data = b"login failed 192.0.2.3\nbad\xff\n"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_bytes(data)
            for source in ("-", str(path)):
                result = subprocess.run([sys.executable, "log_analyzer.py", source, "--summary"],
                                        input=data, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_pipe_encoding_is_independent_of_locale(self):
        import os
        result = subprocess.run([sys.executable, "log_analyzer.py", "-", "--summary"],
                                input=b"login failed \xff\n", capture_output=True,
                                env={**os.environ, "PYTHONIOENCODING": "cp1252"})
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

    def test_oversized_line_aborts_without_partial_summary(self):
        command = [sys.executable, "log_analyzer.py", "-", "--summary"]
        for size, expected in [(1048576, 0), (1048577, 2)]:
            data = b"login failed 192.0.2.1\n" + b"x" * size
            result = subprocess.run(command, input=data, capture_output=True)
            self.assertEqual(result.returncode, expected)
            if expected:
                self.assertEqual(result.stdout, b"")

    def test_incomplete_attribution_precedes_alert(self):
        command = [sys.executable, "log_analyzer.py", "-", "--summary", "--fail-on-alert",
                   "--source-field", "src", "--threshold", "1", "--require-source"]
        good = b"login failed src=192.0.2.3\n"
        for data, code in [(good, 1), (good + b"login failed via 192.0.2.3\n", 2)]:
            run = subprocess.run(command, input=data, capture_output=True)
            self.assertEqual(run.returncode, code)
            if code == 2:
                self.assertEqual(run.stdout, b"")
                self.assertNotIn(b"192.0.2.3", run.stderr)

    def test_require_data_distinguishes_silence(self):
        command = [sys.executable, "log_analyzer.py", "-", "--summary", "--require-data"]
        for data, code in [(b"", 2), (b"\n \t\n", 2), (b"login accepted\n", 0)]:
            run = subprocess.run(command, input=data, capture_output=True)
            self.assertEqual(run.returncode, code)
            if code:
                self.assertEqual(run.stdout, b"")
            else:
                self.assertIn(b'"failed_lines": 0', run.stdout)
