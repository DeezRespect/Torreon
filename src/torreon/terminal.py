"""Terminal output, drawn with the same wall and the same wording as the report.

Evidence comes from the scanned servers. It is printed as plain text with
control characters removed, so a header cannot style or drive the terminal.
"""

from __future__ import annotations

from rich.console import Console, Group
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from .checks import REGISTRY
from .controls import describe
from .models import DomainReport, ScanReport, Severity
from .ui.view import SEVERITIES, WallRow, areas, headline, no_answer, summary, wall_row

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
LETTERS = {"pass": "#", "low": "L", "medium": "M", "high": "H", "critical": "C", "unknown": "?", "empty": "."}


def _can_draw(console: Console) -> bool:
    try:
        "".join(BLOCKS.values()).encode(console.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def clean(value: str) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in value)


def _wall_line(row: WallRow, glyphs: dict[str, str]) -> Text:
    line = Text()
    for i, area in enumerate(row.areas):
        if i:
            line.append("  ")
        for j, cell in enumerate(area):
            line.append((" " if j else "") + glyphs[cell.state], style=COLOURS[cell.state])
    return line


def print_domain(console: Console, d: DomainReport) -> None:
    standing = f"grade {d.grade}, {d.score} of 100" if d.graded else "no grade"
    console.print()
    console.print(Text.assemble((d.domain, "bold"), "  ", standing))
    if not d.answered:
        console.print(Text(no_answer(d), style=COLOURS["medium"]))
    for f in d.issues:
        style = COLOURS[f.severity.value]
        lines = [
            Text.assemble((clean(f.title), "bold"), (f"  {f.check_id}", "dim")),
            Text(clean(f.evidence), style="dim"),
        ]
        if f.recommendation:
            lines.append(Text("Fix: " + clean(f.recommendation)))
        lines.append(Text(", ".join(c.label for c in describe(f.controls)), style="dim"))
        grid = Table.grid(padding=(0, 2))
        grid.add_column(width=8)
        grid.add_column()
        grid.add_row(Text(f.severity.value.capitalize(), style=f"bold {style}"), Group(*lines))
        console.print(Padding(grid, (1, 0, 0, 2)))
    held = d.passed
    if held:
        console.print(
            Padding(Text(f"{len(held)} control{'s' if len(held) != 1 else ''} in place", style=COLOURS["pass"]), (1, 0, 0, 2))
        )
    for e in dict.fromkeys(d.errors):
        console.print(Padding(Text(clean(e), style="dim"), (0, 0, 0, 2)))


def print_summary(console: Console, report: ScanReport, only: set[str] | None = None) -> None:
    glyphs = BLOCKS if _can_draw(console) else LETTERS
    scope = areas(only)
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="dim")
    table.add_column("Domain", overflow="fold")
    table.add_column("  ".join(_heading(a.short, len(a.checks)) for a in scope), no_wrap=True)
    table.add_column("Grade", justify="right")
    table.add_column("Score", justify="right")
    # On a narrow terminal the wall and the grade matter more than the counts.
    counted = SEVERITIES if console.width >= WIDE else []
    for s in counted:
        table.add_column(s.value.capitalize(), justify="right")
    for d in report.domains:
        row = wall_row(d, scope)
        counts = [Text(str(d.count(s)), style=COLOURS[s.value] if d.count(s) and s is not Severity.LOW else "") for s in counted]
        grade = Text(row.grade or "none", style="bold" if row.grade else "dim")
        table.add_row(Text(d.domain), _wall_line(row, glyphs), grade, "" if row.score is None else str(row.score), *counts)
    console.print()
    console.print(table)
    states = [c.state for d in report.domains for c in wall_row(d, scope).cells]
    legend = [("pass", "passed"), *((s.value, s.value) for s in reversed(SEVERITIES)), ("unknown", "not checked")]
    legend.append(("empty", "nothing to check"))
    key = Text()
    for state, name in legend:
        if state in states:
            key.append(f"{glyphs[state]} ", style=COLOURS[state])
            key.append(f"{name}   ", style="dim")
    console.print(key)
    console.print()
    console.print(Text(headline(report).replace("\u00a0", " "), style="bold"))
    if text := summary(report):
        console.print(Text(text))


def _heading(name: str, checks: int) -> str:
    """Fit an area name over its blocks: two characters per check, minus one."""
    width = checks * 2 - 1
    return name[:width].ljust(width)


def print_checks(console: Console) -> None:
    for area in areas():
        console.print()
        console.print(Text(area.name, style="bold"))
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column()
        for c in area.checks:
            grid.add_row(c.id, Text.assemble(c.title, "\n", (c.description, "dim")))
        console.print(Padding(grid, (0, 0, 0, 2)))
    console.print()
    console.print(Text(f"{len(REGISTRY)} checks", style="dim"))
