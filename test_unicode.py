import unittest
from contextlib import redirect_stdout
from io import StringIO
from password_checker import check_password


class UnicodeRules(unittest.TestCase):
    def test_separate_categories(self):
        for token in ["é", "१", " ", "\t"]:
            out = StringIO()
            with redirect_stdout(out):
                check_password("DemoSample12" + token)
            self.assertIn("[FAIL] Contains special character", out.getvalue())

    def test_non_ascii_case(self):
        out = StringIO()
        with redirect_stdout(out):
            check_password("Éléphant१२३!")
        self.assertIn("[PASS] Contains uppercase letter", out.getvalue())
        self.assertIn("[PASS] Contains a number", out.getvalue())
