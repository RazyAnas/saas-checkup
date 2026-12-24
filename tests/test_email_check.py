"""Every record here is made up. No test uses the network."""
import io
import json
import unittest
from unittest import mock

from saas_checkup import email_check
from saas_checkup.email_check import LookupFailed

GOOD_SPF = "v=spf1 include:_spf.mailer.test ~all"
GOOD_DMARC = "v=DMARC1; p=reject; rua=mailto:reports@example.com"


def run(records, domain="example.com"):
    """Check a domain against a made-up {name: [records]} table."""
    def lookup(name):
        value = records.get(name, [])
        if isinstance(value, Exception):
            raise value
        return True, value
    return email_check.check(domain, lookup)


def problems(spf=(GOOD_SPF,), dmarc=(GOOD_DMARC,)):
    result = run({"example.com": list(spf), "_dmarc.example.com": list(dmarc)})
    return {f.id: f for f in result.findings}


class Spf(unittest.TestCase):
    def test_good_records_give_no_problems(self):
        self.assertEqual(problems(), {})

    def test_missing(self):
        self.assertIn("spf-missing", problems(spf=["some-site-verification=123"]))

    def test_two_records(self):
        self.assertIn("spf-multiple", problems(spf=[GOOD_SPF, "v=spf1 -all"]))

    def test_allows_everyone(self):
        for ending in ("+all", "all"):
            found = problems(spf=[f"v=spf1 {ending}"])
            self.assertEqual(found["spf-allows-everyone"].severity, "HIGH")

    def test_neutral_and_no_ending(self):
        self.assertIn("spf-neutral", problems(spf=["v=spf1 ?all"]))
        self.assertIn("spf-no-ending", problems(spf=["v=spf1 ip4:192.0.2.1"]))

    def test_redirect_is_not_a_missing_ending(self):
        self.assertEqual(problems(spf=["v=spf1 redirect=_spf.mailer.test"]), {})

    def test_a_host_named_like_all_is_not_an_ending(self):
        self.assertIn("spf-no-ending", problems(spf=["v=spf1 include:all.mailer.test"]))


class Dmarc(unittest.TestCase):
    def test_missing_fix_starts_with_watching(self):
        finding = problems(dmarc=[])["dmarc-missing"]
        self.assertEqual(finding.severity, "HIGH")
        self.assertIn("p=none; rua=", finding.fix)
        self.assertLess(finding.fix.index("p=none"), finding.fix.index("p=quarantine"))
        self.assertLess(finding.fix.index("p=quarantine"), finding.fix.index("p=reject"))

    def test_watch_only(self):
        found = problems(dmarc=["v=DMARC1; p=none; rua=mailto:a@example.com"])
        self.assertEqual(list(found), ["dmarc-watch-only"])
        self.assertEqual(found["dmarc-watch-only"].severity, "MEDIUM")

    def test_no_reports(self):
        self.assertEqual(list(problems(dmarc=["v=DMARC1; p=reject"])), ["dmarc-no-reports"])

    def test_partial_open_subdomains_invalid_and_duplicate(self):
        self.assertIn("dmarc-partial", problems(dmarc=[GOOD_DMARC + "; pct=20"]))
        self.assertIn("dmarc-subdomains-open", problems(dmarc=[GOOD_DMARC + "; sp=none"]))
        self.assertIn("dmarc-invalid", problems(dmarc=["v=DMARC1; p=banana"]))
        self.assertIn("dmarc-multiple", problems(dmarc=[GOOD_DMARC, GOOD_DMARC]))

    def test_subdomain_uses_the_parents_rule_for_subdomains(self):
        result = run({"app.example.com": [GOOD_SPF],
                      "_dmarc.example.com": [GOOD_DMARC + "; sp=none"]}, "app.example.com")
        self.assertEqual([f.id for f in result.findings], ["dmarc-watch-only"])
        self.assertTrue(any("example.com applies" in n for n in result.notes))


class Unknowns(unittest.TestCase):
    def test_failed_lookup_is_not_reported_as_missing(self):
        result = run({"example.com": LookupFailed("no answer"),
                      "_dmarc.example.com": LookupFailed("no answer")})
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.not_checked), 2)

    def test_domain_that_does_not_exist(self):
        result = email_check.check("nope.test", lambda name: (False, []))
        self.assertEqual(result.findings, [])
        self.assertIn("doesn't exist", result.not_checked[0])

    def test_dkim_is_always_mentioned(self):
        self.assertTrue(any("DKIM isn't checked" in n for n in run({}).notes))


class DnsAnswers(unittest.TestCase):
    def answer(self, data):
        reply = io.BytesIO(json.dumps(data).encode())
        with mock.patch("urllib.request.urlopen", return_value=reply):
            return email_check.txt_records("example.com")

    def test_joins_chunks_and_ignores_other_types(self):
        got = self.answer({"Status": 0, "Answer": [
            {"type": 16, "data": '"v=spf1 include:a.test " "~all"'},
            {"type": 16, "data": "v=spf1 -all"},
            {"type": 5, "data": "alias.test."}]})
        self.assertEqual(got, (True, ["v=spf1 include:a.test ~all", "v=spf1 -all"]))

    def test_no_such_name_and_server_error(self):
        self.assertEqual(self.answer({"Status": 3}), (False, []))
        with self.assertRaises(LookupFailed):
            self.answer({"Status": 2})

    def test_no_network(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            with self.assertRaises(LookupFailed):
                email_check.txt_records("example.com")


if __name__ == "__main__":
    unittest.main()
