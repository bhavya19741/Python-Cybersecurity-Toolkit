import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("hash_generator.py")


class HashCLI(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "sample file.bin"
        content = bytes(range(256)) * 2048
        self.path.write_bytes(content)
        self.expected = hashlib.sha256(content).hexdigest()

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=10,
        )

    def test_machine_readable_digest(self):
        result = self.invoke(self.path)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), self.expected)

    def test_uppercase_checksum(self):
        result = self.invoke(self.path, "--check", self.expected.upper())
        self.assertEqual(result.returncode, 0)
        self.assertIn("verified", result.stdout)

    def test_changed_file(self):
        self.path.write_bytes(b"")
        result = self.invoke(self.path, "--check", self.expected)
        self.assertEqual(result.returncode, 1)
        self.assertIn("mismatch", result.stderr)

    def test_bad_digest_is_distinct_from_mismatch(self):
        for digest in ("g" * 64, "0" * 63, ""):
            with self.subTest(digest=digest):
                self.assertEqual(self.invoke(self.path, "--check", digest).returncode, 2)

    def test_missing_file_or_directory(self):
        self.path.unlink()
        for path in (self.path, self.path.parent):
            with self.subTest(path=path):
                self.assertEqual(self.invoke(path).returncode, 2)

class StreamChecks(unittest.TestCase):
    def test_binary_stream(self):
        for data in (b"", bytes(range(256))):
            expected = hashlib.sha256(data).hexdigest()
            for digest, status in ((expected, 0), ("0" * 64, 1)):
                result = subprocess.run([sys.executable, str(SCRIPT), "-", "--check", digest],
                                        input=data, capture_output=True)
                self.assertEqual(result.returncode, status)
