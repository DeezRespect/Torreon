"""Torreon's visual layer: one set of templates and styles for the report and the app."""

from __future__ import annotations

import base64
from functools import lru_cache
from importlib import resources
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

from .. import i18n
from .view import ISSUE_STATES, counted_state, plural_domains, short_issue, short_name, state_name

FONT_FACES = (
    ("Archivo", "archivo.woff2", "font-weight:400 750;font-stretch:75% 100%"),
    ("Spline Sans Mono", "spline-sans-mono-400.woff2", "font-weight:400"),
    ("Spline Sans Mono", "spline-sans-mono-600.woff2", "font-weight:600"),
)
REPORT_STYLES = ("tokens.css", "base.css", "wall.css", "report.css")
APP_STYLES = (*REPORT_STYLES, "app.css")


def asset(name: str) -> bytes:
    path = resources.files("torreon.ui").joinpath("assets")
    for part in name.split("/"):
        path = path.joinpath(part)
    return path.read_bytes()


def _font_face(family: str, url: str, descriptors: str) -> str:
    return f'@font-face{{font-family:"{family}";src:url({url}) format("woff2");{descriptors};font-display:swap}}'


@lru_cache(maxsize=2)
def stylesheet(embedded: bool) -> str:
    """Full stylesheet. ``embedded`` inlines the fonts for the standalone report."""
    faces = []
    for family, file, descriptors in FONT_FACES:
        if embedded:
            url = "data:font/woff2;base64," + base64.b64encode(asset(f"fonts/{file}")).decode("ascii")
        else:
            url = f"/assets/fonts/{file}"
        faces.append(_font_face(family, url, descriptors))
    files = REPORT_STYLES if embedded else APP_STYLES
    return "\n".join([*faces, *(asset(f).decode("utf-8") for f in files)])


@lru_cache(maxsize=1)
def environment() -> Environment:
    # Evidence contains text sent by the scanned servers, so escaping is always on.
    env = Environment(
        loader=PackageLoader("torreon.ui", "templates"),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=StrictUndefined,
    )
    env.filters.update(translate=i18n.html, short_issue=short_issue)
    env.globals.update(
        _=i18n.html,
        _n=i18n.html_n,
        language=i18n.current,
        languages=i18n.LANGUAGES,
        issue_states=ISSUE_STATES,
        plural_domains=plural_domains,
        short_name=short_name,
        counted_state=counted_state,
        state_name=state_name,
        markup=Markup,
    )
    return env


def render(template: str, **context: Any) -> str:
    return environment().get_template(template).render(**context)


def css_markup() -> Markup:
    return Markup(stylesheet(embedded=True))
