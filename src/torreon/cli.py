"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import TypeVar

from . import __version__
from .accepted import InvalidAcceptance, acceptance, apply, parse
from .compare import compare
from .controls import NORMS
from .i18n import LANGUAGES, _, _n, language
from .models import ScanReport
from .net import LiveTransport
from .reporting import render_csv, render_html, render_json, render_markdown
from .saved import InvalidReport, load
from .scanner import InvalidDomain, normalize, scan

FAIL_LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "never": -1}
T = TypeVar("T")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="torreon",
        description="Passive, read-only security posture assessment for web domains.",
    )
    p.add_argument("--version", action="version", version=f"torreon {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan one or more domains")
    s.add_argument("domains", nargs="*", help="domains or URLs to assess")
    s.add_argument("-f", "--file", type=Path, help="read domains from a file (one per line, # for comments)")
    s.add_argument("--org", help="organisation name shown on the report")
    s.add_argument("--only", help="comma-separated check IDs or categories (e.g. TRN-001,email)")
    s.add_argument("--compare", type=Path, metavar="FILE", help="JSON report of an earlier scan, to see what changed")
    s.add_argument("--allow-private", action="store_true", help="also contact private or local addresses (your own network)")
    s.add_argument("--workers", type=int, default=4, help="domains scanned in parallel (1-8, default 4)")

    v = sub.add_parser("compare", help="compare two JSON reports, without scanning")
    v.add_argument("reports", nargs=2, type=Path, metavar="FILE", help="JSON reports, in any order")
    for command in (s, v):
        command.add_argument("--html", type=Path, help="write an HTML report")
        command.add_argument("--json", type=Path, help="write a JSON report")
        command.add_argument("--md", type=Path, help="write a Markdown report")
        command.add_argument("--csv", type=Path, help="write one CSV row per finding (risk register)")
        command.add_argument(
            "--norms", choices=sorted(NORMS), action="append", default=[], help="also cite national regulations (ar: Argentina)"
        )
        command.add_argument("--accepted", type=Path, metavar="FILE", help="TOML file with the risks you accept, and until when")
        command.add_argument(
            "--fail-on",
            choices=list(FAIL_LEVELS),
            default="never",
            help="exit with code 2 if any issue at this severity or above is found, or a domain could not be assessed (for CI)",
        )
        command.add_argument(
            "--fail-on-new",
            choices=list(FAIL_LEVELS),
            default="never",
            help="like --fail-on, but only for issues that are new, worse or have no earlier result to compare with",
        )
        command.add_argument("-q", "--quiet", action="store_true", help="only print the summary")

    w = sub.add_parser("serve", help="open the local web app (this computer only)")
    w.add_argument("--port", type=int, default=8321, help="port on 127.0.0.1 (default 8321)")
    w.add_argument("--no-browser", action="store_true", help="do not open the browser")

    c = sub.add_parser("checks", help="list every check and what it verifies")
    for command in (s, v, w, c):
        command.add_argument("--lang", choices=list(LANGUAGES), help="language of reports and messages (default: en)")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # a legacy code page must not stop a scan
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    run = {"checks": _list_checks, "serve": _serve, "scan": _scan, "compare": _compare}[args.command]
    with language(args.lang or "en"):
        try:
            return run(args)
        except _Stop as exc:
            from rich.console import Console
            from rich.text import Text

            Console(stderr=True).print(Text(str(exc), style="red"))
            return 1


def _list_checks(args: argparse.Namespace) -> int:
    from rich.console import Console

    from .terminal import print_checks

    print_checks(Console())
    return 0


def _serve(args: argparse.Namespace) -> int:
    import webbrowser

    from rich.console import Console
    from rich.text import Text

    from .web import Server

    console = Console()
    try:
        server = Server(args.port, lang=args.lang)
    except (OSError, OverflowError) as exc:
        text = _("Could not listen on port {port} ({reason}). Try another one with --port.", port=args.port, reason=exc)
        Console(stderr=True).print(Text(text, style="red"))
        return 1
    console.print(_("Torreon is running at {url}", url=server.url), highlight=False)
    console.print(Text(_("Only this computer can open it. Press Ctrl+C to stop."), style="dim"))
    if not args.no_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print(_("Torreon stopped."))
    finally:
        server.server_close()
    return 0


def _read_targets(args: argparse.Namespace) -> list[str]:
    targets = list(args.domains)
    if args.file:
        for line in args.file.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                targets.append(line)
    return targets


class _Stop(Exception):
    """Something the person has to correct. The message is already translated."""


def _read(path: Path, parser: Callable[[str], T]) -> T:
    try:
        return parser(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise _Stop(_("Could not read {file}: {reason}", file=path, reason=exc)) from exc
    except (InvalidAcceptance, InvalidReport) as exc:
        raise _Stop(f"{path}: {_(exc.args[0])}") from exc


def _scan(args: argparse.Namespace) -> int:
    from rich.console import Console
    from rich.text import Text

    console = Console()
    targets = _read_targets(args)
    if not targets:
        raise _Stop(_("No domains given. Pass domains as arguments or with --file."))
    try:
        for t in targets:
            normalize(t)
    except InvalidDomain as exc:
        raise _Stop(_(exc.args[0])) from exc
    if args.fail_on_new != "never" and not args.compare:
        raise _Stop(_("--fail-on-new needs an earlier report. Add it with --compare."))
    accepted = _read(args.accepted, parse) if args.accepted else []
    before = _read(args.compare, load) if args.compare else None

    finished = _("Checked {domain}")  # the callback runs in other threads
    only = {x.strip().lower() if "-" not in x else x.strip().upper() for x in args.only.split(",")} if args.only else None
    with console.status(_n(len(targets), "Checking {n} domain…", "Checking {n} domains…"), spinner="line"):
        report = scan(
            targets,
            transport=LiveTransport(allow_private=True) if args.allow_private else None,
            workers=args.workers,
            only=only,
            organization=args.org,
            on_done=lambda d: console.print(Text(finished.format(domain=d.domain), style="dim")),
        )
    apply(report, accepted)
    if before:
        compare(report, before, only)
    return _finish(args, report, only)


def _compare(args: argparse.Namespace) -> int:
    before, report = sorted((_read(path, load) for path in args.reports), key=lambda r: r.started_at)
    if before.started_at == report.started_at:
        raise _Stop(_("Both files hold the same scan."))
    if args.accepted:
        apply(report, _read(args.accepted, parse))
    compare(report, before)
    return _finish(args, report)


def _finish(args: argparse.Namespace, report: ScanReport, only: set[str] | None = None) -> int:
    """Print the report, save it and decide the exit code."""
    from rich.console import Console
    from rich.text import Text

    from .terminal import print_domain, print_summary

    console = Console()
    if not args.quiet:
        for d in report.domains:
            print_domain(console, d, report, args.norms)
    print_summary(console, report, only)

    lang = args.lang or "en"
    for path, renderer in (
        (args.html, partial(render_html, only=only, lang=lang, norms=args.norms)),
        (args.json, partial(render_json, norms=args.norms)),
        (args.md, partial(render_markdown, lang=lang, norms=args.norms, only=only)),
        (args.csv, partial(render_csv, lang=lang, norms=args.norms)),
    ):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(renderer(report), encoding="utf-8")
            console.print(Text(_("Saved {file}", file=path)))

    if args.fail_on == args.fail_on_new == "never":
        return 0
    silent = [d.domain for d in report.domains if not d.graded]
    if silent:  # a gate must not pass because the site was down
        text = _("Could not assess {domains}. --fail-on counts that as a failure.", domains=", ".join(silent))
        Console(stderr=True).print(Text(text, style="red"))
        return 2
    fresh = (
        {id(c.now) for c in report.comparison.changes if c.status in ("new", "worse", "first")} if report.comparison else set()
    )
    for d in report.domains:
        for f in d.issues:
            if acceptance(report, d.domain, f):
                continue
            level = f.severity.rank
            if level <= FAIL_LEVELS[args.fail_on] or (id(f) in fresh and level <= FAIL_LEVELS[args.fail_on_new]):
                return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
