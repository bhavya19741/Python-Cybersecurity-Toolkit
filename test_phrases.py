import unittest
from log_analyzer import FAILURE


class FailurePhrases(unittest.TestCase):
    def test_whitespace(self):
        self.assertTrue(FAILURE.search("sshd: FAILED\t PASSWORD for test"))

    def test_substrings(self):
        for line in ("invalid username", "prelogin failed", "failed passwordless check"):
            self.assertIsNone(FAILURE.search(line))

    def test_ssh_methods(self):
        for method in ("publickey", "keyboard-interactive/pam"):
            event = f"sshd: Failed {method} for demo from 192.0.2.8 port 2222"
            self.assertTrue(FAILURE.search(event))
            self.assertIsNone(FAILURE.search(event.replace("Failed", "Accepted")))
        self.assertIsNone(FAILURE.search("failed publickeyfile"))
