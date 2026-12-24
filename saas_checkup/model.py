"""The two things a check can return: problems it found, and work it couldn't do."""
from dataclasses import asdict, dataclass, field

SEVERITIES = ("HIGH", "MEDIUM", "LOW")


@dataclass
class Finding:
    check: str      # "email" or "website"
    id: str         # stable name for scripts, e.g. "dmarc-missing"
    severity: str   # one of SEVERITIES
    title: str
    meaning: str    # plain English
    fix: str        # a safe first step
    evidence: str = ""


@dataclass
class CheckResult:
    check: str
    findings: list = field(default_factory=list)
    good: list = field(default_factory=list)          # what is already fine
    not_checked: list = field(default_factory=list)   # what couldn't be checked, and why
    notes: list = field(default_factory=list)

    def as_dict(self):
        return asdict(self)


def sort_findings(findings):
    """Most serious first. Python's sort is stable, so ties keep the order checks found them."""
    return sorted(findings, key=lambda f: SEVERITIES.index(f.severity))
