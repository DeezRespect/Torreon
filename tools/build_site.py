"""Build the project page (docs/index.html) from the same components as the report.

GitHub Pages serves the docs folder. After moving to a custom domain, change
SITE_URL and run:  python tools/build_site.py
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from jinja2 import ChoiceLoader, FileSystemLoader
from markupsafe import Markup

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "examples")]

from demo_report import build  # noqa: E402

from torreon.ui import css_markup, environment  # noqa: E402
from torreon.ui.view import report_view  # noqa: E402

SITE_URL = "https://deezrespect.github.io/torreon/"
REPO_URL = "https://github.com/DeezRespect/torreon"
DESCRIPTION = (
    "A free, open-source tool that checks the security settings any visitor can see on a website and says what to fix first."
)


def png_size(path: Path) -> tuple[int, int]:
    return struct.unpack(">II", path.read_bytes()[16:24])  # type: ignore[return-value]


def main() -> None:
    site = Path(__file__).parent / "site"
    env = environment().overlay(loader=ChoiceLoader([FileSystemLoader(site), environment().loader]))  # type: ignore[list-item]
    view = report_view(build())
    # The rows are an illustration here, so their blocks must not link to findings.
    rows = [_unlinked(r) for r in view["rows"]]
    finding = next(r for v in view["dossiers"] for r in v["major"] if r["f"].title == "SPF allows any sender (+all)")
    html = env.get_template("index.html.j2").render(
        css=css_markup(),
        site_css=Markup((site / "site.css").read_text("utf-8")),
        site_url=SITE_URL,
        repo_url=REPO_URL,
        description=DESCRIPTION,
        scope=view["scope"],
        rows=rows,
        check_count=view["check_count"],
        rec=finding,
        cli_size=png_size(ROOT / "docs" / "img" / "cli.png"),
    )
    (ROOT / "docs" / "index.html").write_text(html, encoding="utf-8")
    (ROOT / "docs" / ".nojekyll").touch()
    print("Wrote docs/index.html")


def _unlinked(row):
    from dataclasses import replace

    return replace(row, anchor=None, areas=[[replace(c, anchor=None) for c in area] for area in row.areas])


if __name__ == "__main__":
    main()
