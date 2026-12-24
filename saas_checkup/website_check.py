"""Run the MDN HTTP Observatory on this computer and explain what it finds.

The Observatory loads the home page a few times, like a browser would, and
reads the security settings the site sends back.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

from .model import CheckResult, Finding

MODULES = Path(__file__).resolve().parent.parent / "node_modules"
CERTS = Path("node_extra_ca_certs_mozilla_bundle/ca_bundle/ca_intermediate_root_bundle.pem")
MIN_NODE = 24
TIMEOUT_SECONDS = 60
INSTALL_HINT = "Run `npm ci` in the saas-checkup folder, then try again"

# For each Observatory test: title, what it means, a safe fix.
EXPLAIN = {
    "content-security-policy": (
        "Weak or missing content rules (CSP)",
        "If an attacker slips a script into one of your pages, the browser has little or nothing "
        "telling it to refuse.",
        "Start with the header Content-Security-Policy-Report-Only, which reports without "
        "blocking. Fix what it lists, then switch to Content-Security-Policy."),
    "cookies": (
        "Cookies aren't fully protected",
        "Cookies often keep people signed in. Without the right flags they can leak or be "
        "misused by another site.",
        "Set Secure, HttpOnly and SameSite=Lax on sign-in cookies. Test signing in, including "
        "through other providers, before release."),
    "cross-origin-embedder-policy": (
        "Embedding rule can't be read (COEP)",
        "The header is there, but browsers can't understand it, so they ignore it.",
        "Correct the Cross-Origin-Embedder-Policy value, or remove it if you don't need it."),
    "cross-origin-opener-policy": (
        "Window rule can't be read (COOP)",
        "The header is there, but browsers can't understand it, so they ignore it.",
        "Correct the Cross-Origin-Opener-Policy value. same-origin-allow-popups is a gentle "
        "start."),
    "cross-origin-resource-policy": (
        "Resource rule can't be read (CORP)",
        "The header is there, but browsers can't understand it, so they ignore it.",
        "Correct the Cross-Origin-Resource-Policy value. same-site is a common choice."),
    "cross-origin-resource-sharing": (
        "Other websites may read signed-in data (CORS)",
        "The site appears to let any website make requests as your signed-in user and read the "
        "answers.",
        "Allow only the exact sites you trust, never whatever site is asking. Remove "
        "Access-Control-Allow-Credentials where you don't need it."),
    "redirection": (
        "Visitors aren't moved safely to HTTPS",
        "Someone typing your address can start on an unencrypted page, which others on the "
        "network can read or change.",
        "Redirect http:// to https:// on the same host first, then to any other address."),
    "referrer-policy": (
        "Links can leak page addresses",
        "When a visitor follows a link away, the other site may learn which page they were on.",
        "Send Referrer-Policy: strict-origin-when-cross-origin."),
    "strict-transport-security": (
        "Browsers aren't told to always use HTTPS (HSTS)",
        "A returning visitor can still be pushed to an unencrypted copy of your site.",
        "Once all pages work over HTTPS, send Strict-Transport-Security with a short max-age "
        "such as 300. Raise it in steps to at least six months. Add includeSubDomains or "
        "preload only when every subdomain is ready, because they're slow to undo."),
    "subresource-integrity": (
        "Outside scripts aren't checked for changes",
        "If a script you load from another server is altered, your pages will run the altered "
        "copy.",
        "Load scripts over HTTPS and host them yourself where you can. For fixed versions, add "
        "an integrity value."),
    "x-content-type-options": (
        "Browsers may guess file types",
        "A browser could treat an uploaded file as a script.",
        "Send X-Content-Type-Options: nosniff."),
    "x-frame-options": (
        "Your site can be shown inside another site",
        "A hostile page can hide yours in a frame and trick people into clicking on it.",
        "Send Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN "
        "for old browsers). List any partner that embeds you first."),
}

BAD_CERTIFICATE = (
    "The site's certificate isn't trusted",
    "Browsers will show visitors a warning, and the connection may not be private.",
    "Open the site in a browser and read the warning. The certificate has usually expired, or "
    "is for another name. Renew or replace it before changing anything else.")
NO_HTTPS = (
    "The site doesn't work over HTTPS",
    "Everything visitors send or read, passwords included, can be seen by others on the network.",
    "Turn on HTTPS at your web host, which is usually free. Then redirect http:// to https://.")

# Results where the general explanation above would point people at the wrong fix. They are
# always HIGH, because encryption itself is failing.
ENCRYPTION_FAILING = {
    "hsts-invalid-cert": BAD_CERTIFICATE,
    "redirection-invalid-cert": BAD_CERTIFICATE,
    "hsts-not-implemented-no-https": NO_HTTPS,
}


class NotChecked(Exception):
    """The website check couldn't run, and this is why."""


def severity(result_code, points):
    if result_code in ENCRYPTION_FAILING or points <= -40:
        return "HIGH"
    return "MEDIUM" if points <= -20 else "LOW"


def run_observatory(domain, modules=MODULES):
    """Return the Observatory's JSON answer, or raise NotChecked with the reason."""
    node = shutil.which("node")
    if not node:
        raise NotChecked(f"Node.js isn't installed. It needs version {MIN_NODE} or newer")
    package = modules / "@mdn" / "mdn-http-observatory"
    script = package / "src" / "scan.js"
    if not script.exists() or not (package / "conf" / "hsts-preload.json").exists():
        raise NotChecked(f"the website checker isn't fully installed. {INSTALL_HINT}")

    # Third-party code gets only the settings it needs, not everything in your shell.
    keep = ("PATH", "HOME", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    # Start the scan script directly instead of using the Observatory's own launcher. The
    # launcher loads intermediate certificates without the root ones, which makes some valid
    # sites look broken. It also fails if a folder name has a space.
    certs = modules / CERTS
    if certs.exists():
        env["NODE_EXTRA_CA_CERTS"] = str(certs)

    try:
        version = subprocess.run([node, "--version"], capture_output=True, text=True,
                                 timeout=10, env=env).stdout.strip()
        if int(version.lstrip("v").split(".")[0]) < MIN_NODE:
            raise NotChecked(f"Node.js {version} is too old. It needs version {MIN_NODE} or newer")
        done = subprocess.run([node, str(script), domain], capture_output=True, text=True,
                              encoding="utf-8", timeout=TIMEOUT_SECONDS, env=env)
    except subprocess.TimeoutExpired:
        raise NotChecked("the website checker took too long and was stopped") from None
    except (OSError, ValueError) as e:
        raise NotChecked(f"Node.js couldn't be started ({e})") from e

    try:
        data = json.loads(done.stdout)
    except ValueError:
        raise NotChecked(f"the website checker gave no readable answer (exit code "
                         f"{done.returncode})") from None
    if data.get("error"):
        raise NotChecked(f"the website checker said: {data['error']}")
    if not data.get("tests"):
        raise NotChecked("the website checker returned no results")
    return data


def explain(data):
    result = CheckResult("website")
    scan = data.get("scan", {})
    if scan.get("grade"):
        result.notes.append(f"Observatory grade: {scan['grade']} ({scan.get('score')} points).")
    destination = data["tests"].get("redirection", {}).get("destination")
    if destination:
        result.notes.append(f"The page that was checked: {destination}")

    problems = []
    for name, test in data["tests"].items():
        code, points = test.get("result"), test.get("scoreModifier") or 0
        if not code:
            result.not_checked.append(f"Website test '{name}': the checker gave no result.")
        elif test.get("pass") is False or points < 0:
            title, meaning, fix = ENCRYPTION_FAILING.get(code) or EXPLAIN.get(name, (
                name, "The Observatory marked this test as failed.",
                "Look up this test in the MDN HTTP Observatory documentation."))
            problems.append((points, Finding("website", name, severity(code, points), title,
                                             meaning, fix, f"Observatory result: {code}")))
    result.findings = [f for _, f in sorted(problems, key=lambda p: p[0])]
    passed = len(data["tests"]) - len(problems) - len(result.not_checked)
    result.good.append(f"{passed} of {len(data['tests'])} website tests passed.")
    return result


def check(domain, run=run_observatory):
    try:
        return explain(run(domain))
    except NotChecked as e:
        return CheckResult("website", not_checked=[f"Website settings: {e}."])
