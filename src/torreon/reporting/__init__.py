"""Report writers. Each takes a ScanReport and returns text."""

from __future__ import annotations

import csv
import io
import json

from ..controls import describe
from ..models import ScanReport, Severity
from .html import render_html

__all__ = ["render_csv", "render_html", "render_json", "render_markdown"]


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_csv(report: ScanReport) -> str:
    """One row per finding: handy for risk registers and spreadsheets."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["domain", "check_id", "status", "severity", "category", "title", "evidence", "recommendation", "controls"])
    for d in report.domains:
        for f in sorted(d.findings, key=lambda x: (x.passed, x.severity.rank)):
            w.writerow(
                [
                    d.domain,
                    f.check_id,
                    "pass" if f.passed else "issue",
                    f.severity.value,
                    f.category.value,
                    f.title,
                    f.evidence,
                    f.recommendation,
                    "; ".join(c.label for c in describe(f.controls)),
                ]
            )
    return buf.getvalue()


def render_markdown(report: ScanReport) -> str:
    lines = [
        "# Torreón security posture report",
        "",
        f"*Generated {report.started_at:%Y-%m-%d %H:%M} UTC by Torreón {report.tool_version}"
        + (f" for {report.organization}" if report.organization else "")
        + "*",
        "",
        "| Domain | Grade | Score | Critical | High | Medium | Low |",
        "|---|:-:|:-:|:-:|:-:|:-:|:-:|",
    ]
    for d in report.domains:
        cells = [f"**{d.grade or 'none'}**", "" if d.score is None else d.score]
        cells += [d.count(s) for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)]
        lines.append(f"| {d.domain} | " + " | ".join(str(c) for c in cells) + " |")
    for d in report.domains:
        lines += ["", f"## {d.domain}: " + (f"{d.grade} ({d.score}/100)" if d.graded else "no grade"), ""]
        if not d.answered:
            lines += ["The web server did not answer, so most checks could not run.", ""]
        elif not d.graded:
            lines.append("No check returned a result.")
        elif not d.issues:
            lines.append("No issues found.")
        for f in d.issues:
            controls = ", ".join(c.label for c in describe(f.controls))
            lines += [
                f"### [{f.severity.value.upper()}] {f.title} `{f.check_id}`",
                "",
                f"- **Evidence:** {f.evidence}",
                f"- **Recommendation:** {f.recommendation}",
                f"- **Controls:** {controls}",
                "",
            ]
        if d.errors:
            lines += ["", "**Scan notes:** " + "; ".join(d.errors)]
    return "\n".join(lines) + "\n"
