"""Command line: python3 -m saas_checkup --domain example.com"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone

from . import __version__, email_check, report, website_check

DONE, STOPPED, INCOMPLETE = 0, 2, 3

SENDS = """\
This checkup will:
  1. Ask Google's public DNS service (dns.google) for {domain}'s email records.
     Google sees the domain name and your IP address.
  2. Load {domain}'s home page and robots.txt a few times, like a browser would.
     The site sees your IP address, and so does any site it redirects to.
The report stays on this computer. It needs no account and no key.
"""


def clean_domain(text):
    """Accept 'https://Example.com/page' and return 'example.com'."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip().lower())
    host = re.split(r"[/?#]", host, maxsplit=1)[0].rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        host = ""
    label = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
    last = r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})"       # never all digits, so no IP addresses
    if len(host) > 253 or not re.fullmatch(rf"(?:{label}\.)+{last}", host):
        raise argparse.ArgumentTypeError(f"'{text}' isn't a domain name like example.com")
    return host


def confirm(domain):
    try:
        answer = input(f"Do you own {domain}, or have written permission to check it? Type yes: ")
    except EOFError:
        return False
    return answer.strip().lower() in ("yes", "y")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 -m saas_checkup",
        description="Check the public email and website settings of a domain you own.")
    parser.add_argument("--domain", required=True, type=clean_domain, help="for example example.com")
    parser.add_argument("--json", default="report.json", metavar="FILE",
                        help="where to save the findings as JSON (default: report.json)")
    parser.add_argument("--i-own-this-domain", action="store_true",
                        help="answer the ownership question in advance, for scripts")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    print(SENDS.format(domain=args.domain))
    if not args.i_own_this_domain and not confirm(args.domain):
        print("\nStopped. Nothing was sent. Only check domains you own or may test.")
        return STOPPED

    print("\nChecking. This can take up to a minute...\n", flush=True)
    results = [email_check.check(args.domain), website_check.check(args.domain)]
    print(report.as_text(args.domain, results))

    when = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report.as_json(args.domain, results, when), f, indent=2)
            f.write("\n")
    except OSError as e:
        print(f"Couldn't save the JSON report: {e}", file=sys.stderr)
        return STOPPED
    print(f"Saved as JSON: {args.json}")
    return INCOMPLETE if any(r.not_checked for r in results) else DONE
