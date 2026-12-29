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

from playwright.sync_api import Browser, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "examples")]

import build_site  # noqa: E402
import demo_report  # noqa: E402
import rich.console  # noqa: E402
from demo_app import DemoTransport  # noqa: E402

import torreon.scanner  # noqa: E402
from torreon.cli import main as torreon_cli  # noqa: E402
from torreon.i18n import LANGUAGES  # noqa: E402
from torreon.web import Server  # noqa: E402

IMG = ROOT / "docs" / "img"
DOMAINS = [f"{name}.acme.example" for name in ("portal", "shop", "legacy", "old")]
ORG = {"en": "ACME (demo data)", "es": "ACME (datos de ejemplo)"}


def terminal_html(lang: str) -> str:
    """Run the real command and keep its coloured output, without the spinner that a terminal erases."""
    real = rich.console.Console
    console = real(
        record=True, width=124, force_terminal=True, force_interactive=False, color_system="truecolor", file=io.StringIO()
    )
    torreon.scanner.LiveTransport = lambda: DemoTransport(0)  # type: ignore[assignment,misc]
    rich.console.Console = lambda *a, **k: console  # type: ignore[assignment,misc]
    try:
        args = ["scan", *DOMAINS, *(["--lang", lang] if lang != "en" else []), "--quiet"]
        console.print("$ torreon " + " ".join(args), style="dim", highlight=False)
        torreon_cli(args)
    finally:
        rich.console.Console = real  # type: ignore[misc]
    html = console.export_html(inline_styles=True)
    return re.sub(r"\n?\x1b\[[0-9;?]*[A-Za-z]", "", html)  # cursor codes, invisible in a terminal


def shoot(browser: Browser, server: Server, lang: str) -> None:
    out = IMG if lang == "en" else IMG / lang
    out.mkdir(exist_ok=True)
    context = browser.new_context(viewport={"width": 1360, "height": 900}, device_scale_factor=1.5, locale=lang)
    page = context.new_page()

    page.goto((ROOT / "docs/sample" / ("" if lang == "en" else lang) / "report.html").as_uri())
    page.wait_for_timeout(400)
    page.set_viewport_size({"width": 1360, "height": 1080})
    page.screenshot(path=out / "report-summary.png")
    page.locator("#wall").screenshot(path=out / "report-wall.png")
    page.add_style_tag(content=".index{display:none}#d1-EML-001,.case{padding:1.5rem!important;border:0!important}")
    page.locator("#d1-EML-001").screenshot(path=out / "report-finding.png")
    page.locator(".case").nth(2).screenshot(path=out / "report-case.png")

    page.add_style_tag(
        content="#changes{padding-block:2.5rem!important;border:0!important}#changes .aside{position:static}"
        # The whole section is long. These parts say less in a picture.
        "#changes .group:has(.is-unknown),#changes .group:has([href*=EML-002]):not(:has(.was)){display:none}"
        "#changes .moves,#changes .note:last-child{display:none}"
    )
    page.locator("#changes").screenshot(path=out / "report-changes.png")

    page.set_viewport_size({"width": 1360, "height": 900})
    page.goto(server.url)
    page.fill("#domains", "\n".join(DOMAINS))
    page.fill("#org", ORG[lang])
    page.wait_for_timeout(600)
    page.locator("h1").click()
    page.set_viewport_size({"width": 1360, "height": 1130})
    page.screenshot(path=out / "app-new-scan.png")
    page.set_viewport_size({"width": 1360, "height": 900})
    page.click("#scan button")
    page.get_by_text(re.compile(r"^2 \w+ 4 ")).wait_for()
    page.screenshot(path=out / "app-progress.png")
    page.locator(".exports").wait_for()
    page.screenshot(path=out / "app-result.png")
    page.goto(page.url + "/repairs")
    page.set_viewport_size({"width": 1360, "height": 1000})
    page.screenshot(path=out / "app-repairs.png")

    page = context.new_page()
    page.set_viewport_size({"width": 1160, "height": 300})
    page.set_content(terminal_html(lang))
    page.add_style_tag(
        content="body{margin:0;background:#141817!important;color:#e4e6e0!important}"
        "pre{margin:0!important;padding:28px 32px;width:max-content;font:15px/1.25 'DejaVu Sans Mono',monospace!important}"
    )
    page.locator("pre").screenshot(path=out / "cli.png")
    context.close()


def social(browser: Browser, lang: str) -> None:
    out = IMG if lang == "en" else IMG / lang
    page = browser.new_page(viewport={"width": 1200, "height": 630})
    page.goto((ROOT / "docs" / ("" if lang == "en" else lang) / "index.html").as_uri())
    page.add_style_tag(
        content=".sitebar nav,.tongues,.go,.wall-intro,.repairs{display:none!important}"
        ".opening .page{display:block!important;padding-block:2.25rem 2rem!important}"
        ".opening .lede{margin-top:1.5rem!important;max-width:60ch!important}"
        ".wall-section{padding-block:1.5rem!important}h1{font-size:3.75rem!important;max-width:none!important}"
    )
    page.wait_for_timeout(300)
    page.screenshot(path=out / "social.png")
    page.close()


def main() -> None:
    demo_report.main()
    server = Server(0, transport_factory=lambda: DemoTransport(0.4))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=sys.argv[1] if len(sys.argv) > 1 else None)
        for lang in LANGUAGES:
            shoot(browser, server, lang)
        build_site.main()
        for lang in LANGUAGES:
            social(browser, lang)
        browser.close()
    server.shutdown()


if __name__ == "__main__":
    main()
