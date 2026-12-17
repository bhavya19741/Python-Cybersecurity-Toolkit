import json
import unittest
from unittest.mock import patch, mock_open
from io import StringIO
from log_analyzer import analyze_log


class Counts(unittest.TestCase):
    def test_unattributed_and_repeated(self):
        lines = "login failed 192.0.2.1 192.0.2.1\nlogin failed unknown\nlogin failed 192.0.2.1\n"
        with patch("builtins.open", mock_open(read_data=lines)), patch("sys.stdout", new_callable=StringIO) as out:
            self.assertEqual(analyze_log("fixture", 2, summary=True), 0)
            self.assertEqual(json.loads(out.getvalue()), {
                "failed_lines": 3, "without_address": 1,
                "distinct_addresses": 1, "flagged_addresses": 1})
