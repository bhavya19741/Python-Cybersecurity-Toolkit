from contextlib import redirect_stderr, redirect_stdout
import getpass
from io import StringIO
import unittest
from unittest.mock import patch
import warnings

import password_checker


class PasswordPromptTests(unittest.TestCase):
    def test_no_visible_fallback(self):
        def fallback(prompt):
            warnings.warn("no terminal", getpass.GetPassWarning)
            self.fail("Visible fallback should never run")

        with patch.object(getpass, "getpass", fallback), redirect_stderr(StringIO()):
            self.assertEqual(password_checker.main(), 2)

    def test_synthetic_input_not_in_report(self):
        value = "Example!12345"
        output = StringIO()
        with patch.object(getpass, "getpass", return_value=value), redirect_stdout(output):
            self.assertEqual(password_checker.main(), 0)
        self.assertIn("Strength assessment", output.getvalue())
        self.assertNotIn(value, output.getvalue())

    def test_prompt_interrupted(self):
        with patch.object(getpass, "getpass", side_effect=KeyboardInterrupt):
            self.assertEqual(password_checker.main(), 130)
