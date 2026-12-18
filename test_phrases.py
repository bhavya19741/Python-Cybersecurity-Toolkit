import unittest
from log_analyzer import FAILURE


class FailurePhrases(unittest.TestCase):
    def test_whitespace(self):
        self.assertTrue(FAILURE.search("sshd: FAILED\t PASSWORD for test"))

    def test_substrings(self):
        for line in ("invalid username", "prelogin failed", "failed passwordless check"):
            self.assertIsNone(FAILURE.search(line))
