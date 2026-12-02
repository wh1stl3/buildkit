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
