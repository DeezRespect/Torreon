"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from functools import partial
from pathlib import Path

from . import __version__
from .net import LiveTransport
from .reporting import render_csv, render_html, render_json, render_markdown
from .scanner import InvalidDomain, normalize, scan

FAIL_LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "never": 99}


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
    s.add_argument("--html", type=Path, help="write an HTML report")
    s.add_argument("--json", type=Path, help="write a JSON report")
    s.add_argument("--md", type=Path, help="write a Markdown report")
    s.add_argument("--csv", type=Path, help="write one CSV row per finding (risk register)")
    s.add_argument("--org", help="organisation name shown on the report")
    s.add_argument("--only", help="comma-separated check IDs or categories (e.g. TRN-001,email)")
    s.add_argument("--allow-private", action="store_true", help="also contact private or local addresses (your own network)")
    s.add_argument("--workers", type=int, default=4, help="domains scanned in parallel (1-8, default 4)")
    s.add_argument(
        "--fail-on",
        choices=list(FAIL_LEVELS),
        default="never",
        help="exit with code 2 if any issue at this severity or above is found, or a domain could not be assessed (for CI)",
    )
    s.add_argument("-q", "--quiet", action="store_true", help="only print the summary table")

    w = sub.add_parser("serve", help="open the local web app (this computer only)")
    w.add_argument("--port", type=int, default=8321, help="port on 127.0.0.1 (default 8321)")
    w.add_argument("--no-browser", action="store_true", help="do not open the browser")

    sub.add_parser("checks", help="list every check and what it verifies")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # a legacy code page must not stop a scan
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    if args.command == "checks":
        return _list_checks()
    if args.command == "serve":
        return _serve(args)
    return _scan(args)


def _list_checks() -> int:
    from rich.console import Console

    from .terminal import print_checks

    print_checks(Console())
    return 0


def _serve(args: argparse.Namespace) -> int:
    import webbrowser

    from rich.console import Console

    from .web import Server

    console = Console()
    try:
        server = Server(args.port)
    except (OSError, OverflowError) as exc:
        Console(stderr=True).print(f"[red]Could not listen on port {args.port}[/] ({exc}). Try another one with --port.")
        return 1
    console.print(f"Torreón is running at [bold]{server.url}[/]")
    console.print("[dim]Only this computer can open it. Press Ctrl+C to stop.[/]")
    if not args.no_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("Torreón stopped.")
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


def _scan(args: argparse.Namespace) -> int:
    from rich.console import Console
    from rich.markup import escape

    from .terminal import print_domain, print_summary

    console = Console(stderr=False)
    err = Console(stderr=True)
    targets = _read_targets(args)
    if not targets:
        err.print("[red]No domains given.[/] Pass domains as arguments or with --file.")
        return 1
    try:
        for t in targets:
            normalize(t)
    except InvalidDomain as exc:
        err.print(f"[red]{escape(str(exc))}[/]")
        return 1

    only = {x.strip().lower() if "-" not in x else x.strip().upper() for x in args.only.split(",")} if args.only else None

    with console.status(f"Checking {len(targets)} domain{'s' if len(targets) != 1 else ''}…", spinner="line"):
        report = scan(
            targets,
            transport=LiveTransport(allow_private=True) if args.allow_private else None,
            workers=args.workers,
            only=only,
            organization=args.org,
            on_done=lambda d: console.print(f"[dim]Checked {d.domain}[/]"),
        )

    if not args.quiet:
        for d in report.domains:
            print_domain(console, d)
    print_summary(console, report, only)

    for path, renderer in (
        (args.html, partial(render_html, only=only)),
        (args.json, render_json),
        (args.md, render_markdown),
        (args.csv, render_csv),
    ):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(renderer(report), encoding="utf-8")
            console.print(f"Saved {escape(str(path))}", highlight=False)

    if args.fail_on == "never":
        return 0
    silent = [d.domain for d in report.domains if not d.graded]
    if silent:  # a gate must not pass because the site was down
        err.print(f"[red]Could not assess {escape(', '.join(silent))}.[/] --fail-on counts that as a failure.")
        return 2
    threshold = FAIL_LEVELS[args.fail_on]
    worst = min((f.severity.rank for d in report.domains for f in d.issues), default=None)
    return 2 if worst is not None and worst <= threshold else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
