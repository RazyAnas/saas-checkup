"""Turn check results into one readable page and one JSON document."""
import textwrap

from . import __version__
from .model import SEVERITIES, sort_findings

WIDTH = 78
TOP = 3
LINE = "=" * WIDTH


def clean(text):
    """Records come from the internet, so drop anything that could control the terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def wrap(text, first="", rest=None):
    return textwrap.fill(clean(text), WIDTH, initial_indent=first,
                         subsequent_indent=" " * len(first) if rest is None else rest,
                         break_on_hyphens=False)


def _finding(number, f):
    lines = [wrap(f"{f.title}", f"{number}. [{f.severity}] ", "   "),
             wrap(f.meaning, "   Means:  "),
             wrap(f.fix, "   Fix:    ")]
    if f.evidence:
        lines.append(wrap(f.evidence, "   Found:  "))
    return "\n".join(lines) + "\n"


def as_text(domain, results):
    findings = sort_findings([f for r in results for f in r.findings])
    not_checked = [n for r in results for n in r.not_checked]
    counts = ", ".join(f"{sum(f.severity == s for f in findings)} {s.lower()}" for s in SEVERITIES)
    out = [LINE, f"CHECKUP FOR {clean(domain)}", f"Problems found: {len(findings)} ({counts})",
           LINE, ""]

    if not_checked:
        out += ["*" * WIDTH, "***  N O T   C H E C K E D  ***".center(WIDTH), "*" * WIDTH]
        out += [wrap(n, "NOT CHECKED - ", "  ") for n in not_checked]
        out += ["This part of the report is unknown. It doesn't mean you're safe.", ""]

    if findings:
        out += ["FIX THESE FIRST", "---------------"]
        out += [_finding(i, f) for i, f in enumerate(findings[:TOP], 1)]
        if len(findings) > TOP:
            out += ["THE REST", "--------"]
            out += [_finding(i, f) for i, f in enumerate(findings[TOP:], TOP + 1)]
    elif not not_checked:
        out += ["No problems found by these checks. They cover only a few public settings.", ""]

    good = [g for r in results for g in r.good]
    if good:
        out += ["ALREADY FINE", "------------"] + [wrap(g, "- ") for g in good] + [""]
    notes = [n for r in results for n in r.notes]
    if notes:
        out += ["GOOD TO KNOW", "------------"] + [wrap(n, "- ") for n in notes] + [""]
    return "\n".join(out)


def as_json(domain, results, when):
    findings = sort_findings([f for r in results for f in r.findings])
    return {
        "tool": "saas-checkup",
        "version": __version__,
        "domain": domain,
        "checked_at": when,
        "findings": [vars(f) for f in findings],
        "not_checked": [n for r in results for n in r.not_checked],
        "good": [g for r in results for g in r.good],
        "notes": [n for r in results for n in r.notes],
    }
