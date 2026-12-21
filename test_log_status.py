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
