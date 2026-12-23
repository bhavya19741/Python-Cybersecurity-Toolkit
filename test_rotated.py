import gzip
import json
import tempfile
import unittest
from pathlib import Path
from io import StringIO
from contextlib import redirect_stdout
from log_analyzer import analyze_log


class RotatedLogs(unittest.TestCase):
    def test_gzip_and_truncation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log.gz"
            data = gzip.compress(b"login failed from 192.0.2.1\n")
            path.write_bytes(data)
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(analyze_log(path, 1, True), 0)
            self.assertEqual(json.loads(out.getvalue())["flagged_addresses"], 1)
            path.write_bytes(data[:-4])
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(analyze_log(path, 1, True), 2)
            self.assertNotIn("192.0.2.1", out.getvalue())

    def test_missing_archive_header(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.gz"
            path.write_bytes(b"")
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(analyze_log(path, 1, True), 2)
            self.assertEqual(out.getvalue(), "")
            path.write_bytes(gzip.compress(b""))
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(analyze_log(path, 1, True), 0)
            self.assertEqual(json.loads(out.getvalue())["failed_lines"], 0)
