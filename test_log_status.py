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
