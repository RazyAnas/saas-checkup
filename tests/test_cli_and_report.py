import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from saas_checkup import cli, report
from saas_checkup.model import CheckResult, Finding


def finding(name, severity):
    return Finding("email", name, severity, f"Title {name}", "Meaning.", "Fix.")


class Report(unittest.TestCase):
    def test_three_most_serious_first_then_the_rest(self):
        text = report.as_text("example.com", [
            CheckResult("email", [finding("low", "LOW"), finding("mid", "MEDIUM")]),
            CheckResult("website", [finding("high", "HIGH"), finding("mid2", "MEDIUM")])])
        order = [text.index(x) for x in ("FIX THESE FIRST", "Title high", "Title mid\n",
                                         "Title mid2", "THE REST", "Title low")]
        self.assertEqual(order, sorted(order))

    def test_not_checked_is_loud_and_never_looks_like_a_pass(self):
        text = report.as_text("example.com", [CheckResult("website", not_checked=["Website: x"])])
        self.assertIn("N O T   C H E C K E D", text)
        self.assertIn("NOT CHECKED - Website: x", text)
        self.assertNotIn("No problems found", text)

    def test_records_cannot_control_the_terminal(self):
        bad = finding("x", "LOW")
        bad.evidence = "v=spf1 \x1b[2J all"
        self.assertNotIn("\x1b", report.as_text("example.com", [CheckResult("email", [bad])]))


class Domain(unittest.TestCase):
    def test_accepts_links_and_capitals(self):
        self.assertEqual(cli.clean_domain("https://Example.com/pricing?x=1"), "example.com")
        self.assertEqual(cli.clean_domain("bücher.example"), "xn--bcher-kva.example")

    def test_refuses_things_that_are_not_domains(self):
        for bad in ("localhost", "127.0.0.1", "--help.com", "a b.com", "", "x@example.com",
                    "example.com:8080"):
            with self.subTest(bad), self.assertRaises(argparse.ArgumentTypeError):
                cli.clean_domain(bad)


class CommandLine(unittest.TestCase):
    def run_cli(self, *extra, typed="yes", website=None):
        email = CheckResult("email", [finding("made-up", "HIGH")])
        website = website or CheckResult("website")
        with tempfile.TemporaryDirectory() as folder, \
             mock.patch("builtins.input", side_effect=[typed]) as ask, \
             mock.patch("saas_checkup.email_check.check", return_value=email) as checked, \
             mock.patch("saas_checkup.website_check.check", return_value=website), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            path = Path(folder) / "out.json"
            code = cli.main(["--domain", "example.com", "--json", str(path), *extra])
            saved = json.loads(path.read_text()) if path.exists() else None
        return code, out.getvalue(), saved, ask, checked

    def test_saying_no_sends_nothing(self):
        code, out, saved, _, checked = self.run_cli(typed="no")
        self.assertEqual((code, saved), (cli.STOPPED, None))
        self.assertIn("Nothing was sent", out)
        checked.assert_not_called()

    def test_yes_prints_and_saves_json(self):
        code, out, saved, _, _ = self.run_cli()
        self.assertEqual(code, cli.DONE)
        self.assertIn("dns.google", out)
        self.assertEqual(saved["findings"][0]["id"], "made-up")
        self.assertEqual(saved["findings"][0]["severity"], "HIGH")

    def test_flag_skips_the_question(self):
        *_, ask, checked = self.run_cli("--i-own-this-domain")
        ask.assert_not_called()
        checked.assert_called_once()

    def test_unfinished_check_changes_the_exit_code(self):
        code, _, saved, _, _ = self.run_cli(
            website=CheckResult("website", not_checked=["Website: made-up reason"]))
        self.assertEqual(code, cli.INCOMPLETE)
        self.assertEqual(saved["not_checked"], ["Website: made-up reason"])


if __name__ == "__main__":
    unittest.main()
