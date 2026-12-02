import unittest
from unittest.mock import patch

from bk import checks
from bk.cli import main


class CheckTests(unittest.TestCase):
    def test_checks(self):
        for name in ("inputs", "delivery", "reuse", "cache"):
            with self.subTest(name=name):
                checks.run(name)

    def test_exit_codes(self):
        self.assertEqual(main(["check", "inputs", "--cache=empty", "--deny-history"]), 0)
        with patch("bk.cli.run", side_effect=checks.CheckFailure("failure")):
            self.assertEqual(main(["check", "delivery", "--fixture=two-rounds"]), 1)
        with self.assertRaises(SystemExit) as error:
            main(["check", "cache", "--cases=wrong"])
        self.assertEqual(error.exception.code, 2)

    def test_deny_history_controls_poisoned_round(self):
        for options, expected in (([], 1), (["--deny-history"], 2)):
            with self.subTest(options=options), patch(
                    "bk.checks.build", wraps=checks.build) as build:
                self.assertEqual(main(["check", "inputs", "--cache=empty"] + options), 0)
                self.assertEqual(build.call_count, expected)
