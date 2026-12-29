"""Report writers. Each takes a ScanReport and returns text.

``lang`` sets the language of everything a person reads. JSON and the column
names and codes of the CSV stay in English, because programs read them.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Collection
from typing import Any

from ..accepted import acceptance
from ..controls import describe, keys_for
from ..i18n import _, _n, language
from ..models import ScanReport
from ..ui.view import SEVERITIES, change_view, claim, no_answer, scenario_view, since, state_name, trend
from .html import render_html

__all__ = ["render_csv", "render_html", "render_json", "render_markdown"]


def render_json(report: ScanReport, norms: Collection[str] = ()) -> str:
    data = report.to_dict()
    for domain in data["domains"]:
        for f in domain["findings"]:
            f["controls"] = list(keys_for(f["check_id"], tuple(f["controls"]), norms))
    data["scenarios"] = [
        {
            "id": c["s"].id,
            "title": c["s"].title,
            "open": [
                {"domain": o["domain"], "issues": [str(x["title"]) for x in o["links"]], "stopped_by": o["cut"]}
                for o in c["open"]
            ],
            "closed": c["closed"],
            "unknown": c["unknown"],
        }
        for c in scenario_view(report, {})
    ]
    data["comparison"] = _comparison(report)
    return json.dumps(data, indent=2, ensure_ascii=False)


def _comparison(report: ScanReport) -> dict[str, Any] | None:
    old = report.comparison
    if not old:
        return None
    return {
        "since": old.since.isoformat(),
        "version": old.before.tool_version,
        "counts": old.counts,
        "changes": [
            {
                "domain": c.domain,
                "check_id": c.check_id,
                "status": c.status,
                "issue": c.title,
                "severity": c.severity.value,
                "issue_before": c.was.title if c.was else None,
                "severity_before": c.was.severity.value if c.was else None,
                "evidence_before": c.was.evidence if c.was else None,
                "evidence": c.seen.evidence if c.seen else None,
            }
            for c in old.changes
        ],
        "cases_stopped": [{"case": i, "domain": d} for i, d in old.stopped],
        "cases_opened": [{"case": i, "domain": d} for i, d in old.opened],
        "not_scanned": old.missing,
    }


def render_csv(report: ScanReport, lang: str = "en", norms: Collection[str] = ()) -> str:
    """One row per finding: handy for risk registers and spreadsheets."""
    buf = io.StringIO()
    if lang != "en":
        buf.write("\ufeff")  # so spreadsheets read the accents
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(
        ["domain", "check_id", "status", "severity", "category", "title", "evidence", "recommendation", "controls"]
        + ["accepted_by", "accepted_until", "accepted_reason", "change"]
    )
    changes = report.comparison.changes if report.comparison else []
    with language(lang):
        for d in report.domains:
            for f in sorted(d.findings, key=lambda x: (x.passed, x.severity.rank)):
                a = None if f.passed else acceptance(report, d.domain, f)
                w.writerow(
                    [
                        d.domain,
                        f.check_id,
                        "pass" if f.passed else "accepted" if a else "issue",
                        f.severity.value,
                        _(f.category.value),
                        _(f.title),
                        _cell(_(f.evidence)),
                        _(f.recommendation),
                        "; ".join(c.label for c in describe(f.check_id, f.controls, norms)),
                        *((_cell(a.owner), a.expires.isoformat(), _cell(a.reason)) if a else ("", "", "")),
                        next((c.status for c in changes if c.domain == d.domain and f is c.seen), ""),
                    ]
                )
            for c in changes:  # still open as far as anyone knows, so a register must keep them
                if c.status == "unverified" and c.domain == d.domain and c.was:
                    texts = [_(c.was.category.value), _(c.was.title), _cell(_(c.was.evidence)), _(c.was.recommendation)]
                    labels = "; ".join(x.label for x in describe(c.check_id, c.was.controls, norms))
                    w.writerow([d.domain, c.check_id, "unverified", c.severity.value, *texts, labels, "", "", "", "unverified"])
    return buf.getvalue()


def _cell(value: str) -> str:
    """Keep text sent by a server from being read as a formula by a spreadsheet."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def render_markdown(report: ScanReport, lang: str = "en", norms: Collection[str] = ()) -> str:
    with language(lang):
        return _markdown(report, norms)


def _markdown(report: ScanReport, norms: Collection[str]) -> str:
    when = f"{report.started_at:%Y-%m-%d %H:%M} UTC"
    made = (
        _("Generated {when} by Torreon {version} for {name}", when=when, version=report.tool_version, name=report.organization)
        if report.organization
        else _("Generated {when} by Torreon {version}", when=when, version=report.tool_version)
    )
    heads = [_("Domain"), _("Grade"), _("Score"), *(state_name(s.value) for s in SEVERITIES)]
    lines = [f"# {_('Security posture report')}", "", f"*{made}*", ""]
    if text := claim(report):
        lines += [f"**{text}**", ""]
    lines += ["| " + " | ".join(heads) + " |", "|---|" + ":-:|" * (len(heads) - 1)]
    for d in report.domains:
        cells = [f"**{d.grade or _('none')}**", "" if d.score is None else d.score, *(d.count(s) for s in SEVERITIES)]
        lines.append(f"| {d.domain} | " + " | ".join(str(c) for c in cells) + " |")
    if changes := change_view(report, {}):
        title = _("What changed since {date}", date=changes["since"])
        lines += ["", f"## {title}", "", f"{since(report)} {trend(report)}".strip(), ""]
        for g in changes["groups"]:
            lines += [f"**{_(g['name'])}.** {_(g['note'])}", ""]
            for r in g["rows"]:
                told = [(_("Before"), r["before"]), (_("Now"), r["now"])]
                seen = ". ".join(f"{name}: {_(text).rstrip('.')}" for name, text in told if text)
                lines.append(f"- {_(r['title'])} ({r['domain']}). {seen}.")
            lines.append("")
        lines.pop()
    opened = [c for c in scenario_view(report, {}) if c["open"]]
    if opened:
        lines += ["", f"## {_('What someone could do today')}", ""]
        for c in opened:
            where = ", ".join(o["domain"] for o in c["open"])
            lines.append(f"- **{_(c['s'].title)}** ({where}). {_(c['s'].story)} {_(c['s'].condition)}")
    if report.accepted:
        lines += ["", f"## {_('Accepted risks')}", ""]
        for risk in report.accepted:
            text = _(
                "{issue} on {domain}, until {date}. Responsible: {owner}. Reason: {reason}.",
                issue=_(risk.issue),
                domain=risk.domain,
                date=risk.expires.isoformat(),
                owner=risk.owner,
                reason=risk.reason.rstrip("."),
            )
            if risk.status == "expired":
                text += " " + _("Expired. The issue counts again.")
            elif risk.status == "unknown":
                text += " " + _("Could not be checked in this scan.")
            elif risk.status == "unused":
                text += " " + _("Not found in this scan. This entry can go.")
            lines.append(f"- {text}")
    for d in report.domains:
        lines += ["", f"## {d.domain}: " + (f"{d.grade} ({d.score}/100)" if d.graded else _("no grade")), ""]
        if not d.answered:
            lines += [no_answer(d), ""]
        elif not d.graded:
            lines.append(_("No check returned a result."))
        elif not d.issues:
            lines.append(_("No issues found."))
        for f in d.issues:
            controls = ", ".join(c.label for c in describe(f.check_id, f.controls, norms))
            lines += [
                f"### [{state_name(f.severity.value).upper()}] {_(f.title)} `{f.check_id}`",
                "",
                f"- **{_('Evidence')}:** {_(f.evidence)}",
                f"- **{_('Recommended action')}:** {_(f.recommendation)}",
                f"- **{_('Controls')}:** {controls}",
            ]
            if a := acceptance(report, d.domain, f):
                note = _("Accepted by {owner} until {date}: {reason}", owner=a.owner, date=a.expires.isoformat(), reason=a.reason)
                lines.append(f"- {note}")
            lines.append("")
        if d.errors:
            failed = _n(len(d.errors), "{n} request failed", "{n} requests failed")
            lines += ["", f"**{failed}:** " + "; ".join(_(e) for e in dict.fromkeys(d.errors))]
    return "\n".join(lines) + "\n"
