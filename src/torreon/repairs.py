"""What the report would look like after some repairs.

The projection removes the chosen issues and scores the domain again with the
same rules as a scan. It assumes that each repair is done as recommended and
that nothing new shows up behind it.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace

from .models import DomainReport, ScanReport, Severity
from .scanner import score

REPAIRED = "Repaired in this simulation"


def repair_domain(d: DomainReport, titles: Collection[str]) -> DomainReport:
    findings = [
        replace(f, title=REPAIRED, severity=Severity.INFO, passed=True, evidence="", recommendation="")
        if not f.passed and str(f.title) in titles
        else f
        for f in d.findings
    ]
    out = replace(d, findings=findings)
    score(out)
    return out


def repair(report: ScanReport, titles: Collection[str]) -> ScanReport:
    """A copy of the report with those issues repaired on every domain."""
    return replace(report, domains=[repair_domain(d, titles) for d in report.domains])
