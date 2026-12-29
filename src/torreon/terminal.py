"""Terminal output, drawn with the same wall and the same wording as the report.

Evidence comes from the scanned servers. It is printed as plain text with
control characters removed, so a header cannot style or drive the terminal.
"""

from __future__ import annotations

from collections.abc import Collection

from rich.console import Console, Group
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from .accepted import acceptance
from .checks import REGISTRY
from .controls import describe
from .i18n import _, _n
from .models import DomainReport, ScanReport, Severity
from .ui.view import (
    SEVERITIES,
    WallRow,
    areas,
    change_view,
    grade_limits,
    headline,
    no_answer,
    scenario_view,
    state_name,
    summary,
    wall_row,
)

COLOURS = {
    "pass": "#6fbf8f",
    "low": "#b4bdb7",
    "medium": "#e3b341",
    "high": "#f08a4b",
    "critical": "#ff5a4a",
    "unknown": "dim",
    "empty": "dim",
}
# A full block is a control in place; the shorter the block, the deeper the gap.
BLOCKS = {"pass": "█", "low": "▆", "medium": "▄", "high": "▂", "critical": "▁", "unknown": "?", "empty": "·"}
WIDE = 110
# Severities use the first letter of their name, which depends on the language.
PLAIN = {"pass": "#", "unknown": "?", "empty": "."}


def _can_draw(console: Console) -> bool:
    try:
        "".join(BLOCKS.values()).encode(console.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def clean(value: str) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in value)


def _glyphs(console: Console) -> dict[str, str]:
    if _can_draw(console):
        return BLOCKS
    return {**PLAIN, **{s.value: state_name(s.value)[0] for s in SEVERITIES}}


def _wall_line(row: WallRow, glyphs: dict[str, str]) -> Text:
    line = Text()
    for i, area in enumerate(row.areas):
        if i:
            line.append("  ")
        for j, cell in enumerate(area):
            line.append((" " if j else "") + glyphs[cell.state], style=COLOURS[cell.state])
    return line


def print_domain(console: Console, d: DomainReport, report: ScanReport, norms: Collection[str] = ()) -> None:
    standing = _("Grade {grade}, {score} of 100", grade=d.grade, score=d.score) if d.graded else _("No grade")
    console.print()
    console.print(Text.assemble((d.domain, "bold"), "  ", standing))
    if not d.answered:
        console.print(Text(no_answer(d), style=COLOURS["medium"]))
    for f in d.issues:
        style = COLOURS[f.severity.value]
        lines = [
            Text.assemble((clean(_(f.title)), "bold"), (f"  {f.check_id}", "dim")),
            Text(clean(_(f.evidence)), style="dim"),
        ]
        if f.recommendation:
            lines.append(Text(f"{_('Fix')}: {clean(_(f.recommendation))}"))
        lines.append(Text(", ".join(c.label for c in describe(f.check_id, f.controls, norms)), style="dim"))
        if a := acceptance(report, d.domain, f):
            note = _("Accepted by {owner} until {date}: {reason}", owner=a.owner, date=a.expires.isoformat(), reason=a.reason)
            lines.append(Text(clean(note)))
        grid = Table.grid(padding=(0, 2))
        grid.add_column(width=8)
        grid.add_column()
        grid.add_row(Text(state_name(f.severity.value), style=f"bold {style}"), Group(*lines))
        console.print(Padding(grid, (1, 0, 0, 2)))
    held = d.passed
    if held:
        console.print(
            Padding(Text(_n(len(held), "{n} control in place", "{n} controls in place"), style=COLOURS["pass"]), (1, 0, 0, 2))
        )
    for e in dict.fromkeys(d.errors):
        console.print(Padding(Text(clean(_(e)), style="dim"), (0, 0, 0, 2)))


def print_summary(console: Console, report: ScanReport, only: set[str] | None = None) -> None:
    glyphs = _glyphs(console)
    scope = areas(only)
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="dim")
    table.add_column(_("Domain"), overflow="fold")
    table.add_column("  ".join(_heading(_(a.short), len(a.checks)) for a in scope), no_wrap=True)
    table.add_column(_("Grade"), justify="right")
    table.add_column(_("Score"), justify="right")
    # On a narrow terminal the wall and the grade matter more than the counts.
    counted = SEVERITIES if console.width >= WIDE else []
    for s in counted:
        table.add_column(state_name(s.value), justify="right")
    for d in report.domains:
        row = wall_row(d, scope)
        counts = [Text(str(d.count(s)), style=COLOURS[s.value] if d.count(s) and s is not Severity.LOW else "") for s in counted]
        grade = Text(row.grade or _("none"), style="bold" if row.grade else "dim")
        table.add_row(Text(d.domain), _wall_line(row, glyphs), grade, "" if row.score is None else str(row.score), *counts)
    console.print()
    console.print(table)
    states = [c.state for d in report.domains for c in wall_row(d, scope).cells]
    key = Text()
    for state in ("pass", "low", "medium", "high", "critical", "unknown", "empty"):
        if state in states:
            key.append(f"{glyphs[state]} ", style=COLOURS[state])
            key.append(f"{state_name(state).lower()}   ", style="dim")
    console.print(key)
    console.print()
    console.print(Text(headline(report).replace("\u00a0", " "), style="bold"))
    if text := summary(report):
        console.print(Text(text))
    if text := grade_limits(report, only):
        console.print(Text(text, style="dim"))
    _print_changes(console, report)
    opened = [c for c in scenario_view(report, {}) if c["open"]]
    if opened:
        console.print()
        console.print(Text(_("What someone could do today"), style="bold"))
        for c in opened:
            domains = ", ".join(o["domain"] for o in c["open"][:3])
            if len(c["open"]) > 3:
                domains += " " + _("and {n} more", n=len(c["open"]) - 3)
            console.print(Text(f"  {_(c['s'].title)}"))
            console.print(Padding(Text(domains, style="dim"), (0, 0, 0, 4)))
    for status, text in (
        ("expired", _("Accepted risks that expired and count again:")),
        ("unused", _("Accepted risks that were not found and can go:")),
    ):
        names = [f"{_(a.issue)} ({a.domain})" for a in report.accepted if a.status == status]
        if names:
            console.print()
            console.print(Text(f"{text} {', '.join(names)}", style=COLOURS["medium"] if status == "expired" else "dim"))


STATUS_COLOURS = {"new": "high", "worse": "high", "first": "medium", "unverified": "medium", "better": "pass", "fixed": "pass"}
MAX_LINES = 15


def _print_changes(console: Console, report: ScanReport) -> None:
    changes = change_view(report, {})
    if not changes:
        return
    console.print()
    console.print(Text(_("What changed since {date}", date=changes["since"]), style="bold"))
    if changes["trend"]:
        console.print(Text(f"  {changes['trend']}"))
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column()
    for g in changes["groups"]:
        style = COLOURS[STATUS_COLOURS[g["status"]]]
        for i, r in enumerate(g["rows"][:MAX_LINES]):
            grid.add_row(
                Text(_(g["name"]) if not i else "", style=style), Text.assemble(_(r["title"]), (f"  {r['domain']}", "dim"))
            )
        if len(g["rows"]) > MAX_LINES:
            grid.add_row("", Text(_("and {n} more", n=len(g["rows"]) - MAX_LINES), style="dim"))
    console.print(Padding(grid, (0, 0, 0, 2)))


def _heading(name: str, checks: int) -> str:
    """Fit an area name over its blocks: two characters per check, minus one."""
    width = checks * 2 - 1
    if len(name) > width:
        name = name[: width - 1] + "." if width > 3 else name[:1]
    return name.ljust(width)


def print_checks(console: Console) -> None:
    for area in areas():
        console.print()
        console.print(Text(_(area.name), style="bold"))
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column()
        for c in area.checks:
            grid.add_row(c.id, Text.assemble(_(c.title), "\n", (_(c.description), "dim")))
        console.print(Padding(grid, (0, 0, 0, 2)))
    console.print()
    console.print(Text(_n(len(REGISTRY), "{n} check", "{n} checks"), style="dim"))
