"""The website checker's answers here are made up. No test uses the network."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from saas_checkup import website_check
from saas_checkup.website_check import NotChecked


def answer(**tests):
    return {"scan": {"grade": "C", "score": 50},
            "tests": {name.replace("_", "-"): {"result": code, "scoreModifier": points,
                                               "pass": points >= 0}
                      for name, (code, points) in tests.items()}}


class Explain(unittest.TestCase):
    def test_worst_first_and_passes_counted(self):
        result = website_check.explain(answer(
            referrer_policy=("referrer-policy-unsafe", -5),
            cookies=("cookies-session-without-secure-flag", -40),
            x_frame_options=("x-frame-options-not-implemented", -20),
            redirection=("redirection-to-https", 0)))
        self.assertEqual([(f.id, f.severity) for f in result.findings],
                         [("cookies", "HIGH"), ("x-frame-options", "MEDIUM"),
                          ("referrer-policy", "LOW")])
        self.assertIn("1 of 4 website tests passed.", result.good)

    def test_broken_certificate_is_always_high(self):
        result = website_check.explain(answer(
            strict_transport_security=("hsts-invalid-cert", -20)))
        self.assertEqual(result.findings[0].severity, "HIGH")
        self.assertIn("certificate", result.findings[0].title)

    def test_unknown_and_empty_tests_are_not_hidden(self):
        result = website_check.explain(answer(brand_new=("new-fail", -5), cookies=(None, 0)))
        self.assertEqual(result.findings[0].id, "brand-new")
        self.assertIn("cookies", result.not_checked[0])


class CouldNotRun(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.modules = Path(folder.name)

    def install(self):
        package = self.modules / "@mdn" / "mdn-http-observatory"
        for name in ("src/scan.js", "conf/hsts-preload.json"):
            (package / name).parent.mkdir(parents=True, exist_ok=True)
            (package / name).touch()

    def reason(self, node="/usr/bin/node", replies=()):
        with mock.patch("shutil.which", return_value=node), \
             mock.patch("subprocess.run", side_effect=list(replies)):
            with self.assertRaises(NotChecked) as caught:
                website_check.run_observatory("example.com", self.modules)
        return str(caught.exception)

    @staticmethod
    def reply(text, code=0):
        return subprocess.CompletedProcess([], code, stdout=text, stderr="")

    def test_node_missing(self):
        self.assertIn("isn't installed", self.reason(node=None))

    def test_checker_not_installed(self):
        self.assertIn("npm ci", self.reason())

    def test_node_too_old(self):
        self.install()
        self.assertIn("too old", self.reason(replies=[self.reply("v18.0.0")]))

    def test_site_down_timeout_and_nonsense(self):
        self.install()
        node = self.reply("v24.0.0")
        down = self.reply(json.dumps({"error": "The site seems to be down."}), 1)
        self.assertIn("seems to be down", self.reason(replies=[node, down]))
        self.assertIn("too long", self.reason(
            replies=[node, subprocess.TimeoutExpired("node", 60)]))
        self.assertIn("no readable answer", self.reason(replies=[node, self.reply("oops", 1)]))

    def test_your_shell_secrets_are_not_passed_on(self):
        self.install()
        good = self.reply(json.dumps(answer(cookies=("cookies-not-found", 0))))
        with mock.patch("shutil.which", return_value="node"), \
             mock.patch.dict("os.environ", {"MY_API_KEY": "made-up"}), \
             mock.patch("subprocess.run", side_effect=[self.reply("v24.0.0"), good]) as run:
            website_check.run_observatory("example.com", self.modules)
        for call in run.call_args_list:
            self.assertNotIn("MY_API_KEY", call.kwargs["env"])

    def test_root_certificates_are_loaded_too(self):
        """Loading only the intermediate ones made valid sites look broken."""
        self.install()
        certs = self.modules / website_check.CERTS
        certs.parent.mkdir(parents=True)
        certs.touch()
        good = self.reply(json.dumps(answer(cookies=("cookies-not-found", 0))))
        with mock.patch("shutil.which", return_value="node"), \
             mock.patch("subprocess.run", side_effect=[self.reply("v24.0.0"), good]) as run:
            website_check.run_observatory("example.com", self.modules)
        self.assertEqual(run.call_args.kwargs["env"]["NODE_EXTRA_CA_CERTS"], str(certs))
        self.assertIn("root", certs.name)

    def test_reason_reaches_the_report(self):
        def broken(domain):
            raise NotChecked("made-up reason")
        self.assertIn("made-up reason", website_check.check("example.com", broken).not_checked[0])


if __name__ == "__main__":
    unittest.main()
