"""Self-contained HTML report (no scripts, no external assets, prints to PDF).

The layout lives in ``torreon.ui``, which the local app shares. This module only
wraps it in a single file that can be emailed, archived or opened offline.
"""

from __future__ import annotations

from collections.abc import Collection

from ..i18n import language
from ..models import ScanReport
from ..ui import css_markup, render
from ..ui.view import report_view


def render_html(report: ScanReport, only: Collection[str] | None = None, lang: str = "en", norms: Collection[str] = ()) -> str:
    """Render the report. Pass the same ``only`` filter as the scan to show its scope."""
    with language(lang):
        return render("report.html.j2", css=css_markup(), **report_view(report, only, norms))
