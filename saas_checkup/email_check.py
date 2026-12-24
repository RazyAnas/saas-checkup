"""Look up a domain's public SPF and DMARC records and explain them.

These are the same public DNS lookups a mail server makes before accepting an
email. They go to Google's public DNS service, not to the domain itself.
"""
import json
import re
import urllib.parse
import urllib.request

from .model import CheckResult, Finding

DNS_URL = "https://dns.google/resolve?"
DNS_OK, DNS_NO_SUCH_NAME = 0, 3
TXT = 16


class LookupFailed(Exception):
    """The lookup gave no usable answer. That is not the same as 'no record'."""


def txt_records(name):
    """Return (exists, [TXT strings]) for a DNS name."""
    url = DNS_URL + urllib.parse.urlencode({"name": name, "type": "TXT"})
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.load(resp)
    except (OSError, ValueError) as e:
        raise LookupFailed(f"the DNS lookup for {name} failed ({e})") from e
    status = data.get("Status")
    if status == DNS_NO_SUCH_NAME:
        return False, []
    if status != DNS_OK:
        raise LookupFailed(f"the DNS lookup for {name} returned error code {status}")
    return True, [join_chunks(a["data"]) for a in data.get("Answer", []) if a.get("type") == TXT]


def join_chunks(text):
    """Long records arrive as several quoted chunks: "part one" "part two"."""
    if text.startswith('"'):
        return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', text))
    return text


def parse_tags(record):
    """'v=DMARC1; p=none' -> {'v': 'DMARC1', 'p': 'none'}"""
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def check_spf(records, result):
    """SPF: the public list of servers allowed to send email for the domain."""
    spf = [r for r in records if r.lower().split(" ")[0] == "v=spf1"]
    if not spf:
        result.findings.append(Finding(
            "email", "spf-missing", "MEDIUM", "No SPF record",
            "You haven't published which servers may send email for you, so other mail "
            "servers can't tell your real senders from strangers.",
            "List every service that sends email as you (inbox, billing, newsletters, support). "
            "Then publish one SPF record that includes them all, ending in ~all."))
        return
    if len(spf) > 1:
        result.findings.append(Finding(
            "email", "spf-multiple", "MEDIUM", "More than one SPF record",
            "Only one SPF record is allowed. With two or more, mail servers treat SPF as broken.",
            "Merge them into a single record that keeps every sender, then delete the extras.",
            " | ".join(spf)))
        return

    record = spf[0]
    terms = record.lower().split()[1:]
    endings = [t for t in terms if re.fullmatch(r"[-+~?]?all", t)]
    if not endings:
        if any(t.startswith("redirect=") for t in terms):
            result.good.append("SPF record found. It hands the decision to another domain, "
                               "which this tool doesn't follow.")
            return
        result.findings.append(Finding(
            "email", "spf-no-ending", "MEDIUM", "SPF record has no ending rule",
            "The record lists your senders but never says what to do with everyone else.",
            "Check the list is complete, then add ~all at the end.", record))
        return

    ending = endings[0]
    if ending in ("+all", "all"):
        result.findings.append(Finding(
            "email", "spf-allows-everyone", "HIGH", "SPF allows every server on the internet",
            "The record ends by approving everyone, so fake email passes this check.",
            "Check your real senders are listed, then change the ending to ~all.", record))
    elif ending == "?all":
        result.findings.append(Finding(
            "email", "spf-neutral", "MEDIUM", "SPF doesn't give an opinion",
            "?all means 'no comment' about servers that aren't on your list.",
            "Check your real senders are listed, then change the ending to ~all.", record))
    else:
        result.good.append(f"SPF record found, ending in {ending}.")


def find_dmarc(domain, lookup):
    """Return (name, records). A subdomain without its own record uses its parent's."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        _, records = lookup("_dmarc." + name)
        found = [r for r in records if r.split(";")[0].replace(" ", "").lower() == "v=dmarc1"]
        if found:
            return name, found
    return domain, []


def check_dmarc(domain, found_at, records, result):
    """DMARC: tells mail servers what to do with email that fails the checks."""
    if not records:
        result.findings.append(Finding(
            "email", "dmarc-missing", "HIGH", "No DMARC record",
            "Nothing tells mail servers to refuse email that pretends to come from you, "
            "so a fake invoice or password reset is more likely to arrive.",
            "Start by only watching. Publish a TXT record at _dmarc." + domain + ": "
            "\"v=DMARC1; p=none; rua=mailto:<a mailbox you read>\". Read the reports for a few "
            "weeks and fix any real sender that fails. Then move to p=quarantine, and later "
            "p=reject."))
        return
    if len(records) > 1:
        result.findings.append(Finding(
            "email", "dmarc-multiple", "HIGH", "More than one DMARC record",
            "Only one is allowed. With two or more, mail servers ignore them all.",
            "Keep one record and delete the others. If unsure, keep the one with p=none and "
            "reports on, and tighten it later.", " | ".join(records)))
        return

    record, tags = records[0], parse_tags(records[0])
    inherited = found_at != domain
    if inherited:
        result.notes.append(f"{domain} has no DMARC record of its own, so the one on "
                            f"{found_at} applies.")
    policy = tags.get("p", "").lower()
    if inherited and tags.get("sp"):
        policy = tags["sp"].lower()      # sp= is the rule for subdomains

    if policy == "none":
        result.findings.append(Finding(
            "email", "dmarc-watch-only", "MEDIUM", "DMARC is only watching",
            "p=none asks for reports, but fake email is still delivered. It's the right first "
            "step, not the last one.",
            "Read the reports until every real sender passes. Then move to p=quarantine, and "
            "later p=reject.", record))
    elif policy in ("quarantine", "reject"):
        action = "sent to spam" if policy == "quarantine" else "refused"
        result.good.append(f"DMARC is on: email that fails the checks should be {action}.")
        if not inherited and tags.get("sp", "").lower() == "none":
            result.findings.append(Finding(
                "email", "dmarc-subdomains-open", "MEDIUM", "Subdomains aren't protected",
                "sp=none means fake email from names like billing." + domain + " is still "
                "delivered.",
                "Check which subdomains send email. Once they pass, remove sp=none.", record))
        percent = tags.get("pct", "100")
        if percent.isdigit() and int(percent) < 100:
            result.findings.append(Finding(
                "email", "dmarc-partial", "LOW", f"DMARC covers only {percent}% of email",
                "The rule is applied to a share of the failing email. The rest gets a softer rule.",
                "If the reports look clean, raise pct in steps to 100.", record))
    else:
        result.findings.append(Finding(
            "email", "dmarc-invalid", "HIGH", "DMARC record has no valid rule",
            "The record doesn't contain p=none, p=quarantine or p=reject, so it gives little or "
            "no protection.",
            "Set p=none with a report address first, then tighten it.", record))

    if not tags.get("rua"):
        result.findings.append(Finding(
            "email", "dmarc-no-reports", "LOW", "Nobody receives DMARC reports",
            "Without reports you can't see who sends email as you, or whether real email is "
            "failing.",
            "Add rua=mailto:<a mailbox you read> to the record.", record))


def check(domain, lookup=txt_records):
    result = CheckResult("email")
    result.notes.append("DKIM isn't checked. It signs your email, and it can't be looked up "
                        "from the domain name alone.")
    try:
        exists, records = lookup(domain)
        if not exists:
            result.not_checked.append(f"Email records: {domain} doesn't exist. Check the spelling.")
            return result
        check_spf(records, result)
    except LookupFailed as e:
        result.not_checked.append(f"SPF: {e}.")
    try:
        found_at, records = find_dmarc(domain, lookup)
        check_dmarc(domain, found_at, records, result)
    except LookupFailed as e:
        result.not_checked.append(f"DMARC: {e}.")
    return result
