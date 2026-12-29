"""Regenerate the screenshots in docs/img from real output with demo data.

Needs Playwright and Chrome, which are not project dependencies:
    pip install playwright
    python tools/screenshots.py [path to chrome]
"""

from __future__ import annotations

import io
import re
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "examples")]

import build_site  # noqa: E402
import demo_report  # noqa: E402
import rich.console  # noqa: E402
from demo_app import DemoTransport  # noqa: E402

import torreon.scanner  # noqa: E402
from torreon.cli import main as torreon_cli  # noqa: E402
from torreon.web import Server  # noqa: E402

IMG = ROOT / "docs" / "img"
DOMAINS = [f"{name}.acme.example" for name in ("portal", "shop", "legacy", "old")]


def terminal_html() -> str:
    """Run the real command and keep its coloured output, without the spinner that a terminal erases."""
    real = rich.console.Console
    console = real(
        record=True, width=124, force_terminal=True, force_interactive=False, color_system="truecolor", file=io.StringIO()
    )
    torreon.scanner.LiveTransport = lambda: DemoTransport(0)  # type: ignore[assignment,misc]
    rich.console.Console = lambda *a, **k: console  # type: ignore[assignment,misc]
    try:
        console.print("$ torreon scan " + " ".join(DOMAINS) + " --quiet", style="dim", highlight=False)
        torreon_cli(["scan", *DOMAINS, "--quiet"])
    finally:
        rich.console.Console = real  # type: ignore[misc]
    html = console.export_html(inline_styles=True)
    return re.sub(r"\n?\x1b\[[0-9;?]*[A-Za-z]", "", html)  # cursor codes, invisible in a terminal


def main() -> None:
    demo_report.main()
    server = Server(0, transport_factory=lambda: DemoTransport(0.4))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=sys.argv[1] if len(sys.argv) > 1 else None)
        page = browser.new_page(viewport={"width": 1360, "height": 900}, device_scale_factor=1.5)

        page.goto((ROOT / "docs/sample/report.html").as_uri())
        page.wait_for_timeout(400)
        page.set_viewport_size({"width": 1360, "height": 1080})
        page.screenshot(path=IMG / "report-summary.png")
        page.locator("#wall").screenshot(path=IMG / "report-wall.png")
        page.add_style_tag(content=".index{display:none}")
        page.add_style_tag(content="#d1-EML-001{padding:1.5rem;border:0}")
        page.locator("#d1-EML-001").screenshot(path=IMG / "report-finding.png")

        page.set_viewport_size({"width": 1360, "height": 900})
        page.goto(server.url)
        page.fill("#domains", "\n".join(DOMAINS))
        page.fill("#org", "ACME (demo data)")
        page.wait_for_timeout(600)
        page.locator("h1").click()
        page.set_viewport_size({"width": 1360, "height": 1010})
        page.screenshot(path=IMG / "app-new-scan.png")
        page.set_viewport_size({"width": 1360, "height": 900})
        page.click("#scan button")
        page.get_by_text("2 of 4 finished").wait_for()
        page.screenshot(path=IMG / "app-progress.png")
        page.locator(".exports").wait_for()
        page.screenshot(path=IMG / "app-result.png")

        page = browser.new_page(viewport={"width": 1160, "height": 300}, device_scale_factor=1.5)
        page.set_content(terminal_html())
        page.add_style_tag(
            content="body{margin:0;background:#141817!important;color:#e4e6e0!important}"
            "pre{margin:0!important;padding:28px 32px;width:max-content;font:15px/1.25 'DejaVu Sans Mono',monospace!important}"
        )
        page.locator("pre").screenshot(path=IMG / "cli.png")

        build_site.main()
        page = browser.new_page(viewport={"width": 1200, "height": 630})
        page.goto((ROOT / "docs/index.html").as_uri())
        page.add_style_tag(
            content=".sitebar nav,.go,.wall-intro{display:none!important}"
            ".opening .page{display:block!important;padding-block:2.25rem 2rem!important}"
            ".opening .lede{margin-top:1.5rem!important}"
            ".wall-section{padding-block:1.5rem!important}h1{font-size:4rem!important;max-width:none!important}"
        )
        page.wait_for_timeout(300)
        page.screenshot(path=IMG / "social.png")
        browser.close()
    server.shutdown()


if __name__ == "__main__":
    main()
