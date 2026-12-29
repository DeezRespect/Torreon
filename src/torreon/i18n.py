"""Translations.

English is the source language and the key: ``_("No domains")`` looks the text up
in ``locales/<lang>.json`` and falls back to English. Checks always produce
English findings, so a scan can be read in any language and JSON stays stable.
Text with values uses ``Msg``, which remembers its template to be translated later.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from importlib import resources
from typing import Any

from markupsafe import Markup, escape

LANGUAGES = {"en": "English", "es": "Español"}
_current: ContextVar[str] = ContextVar("torreon_language", default="en")


class Msg(str):
    """English text that keeps its template and values."""

    template: str
    params: dict[str, Any]

    def __new__(cls, template: str, **params: Any) -> Msg:
        self = super().__new__(cls, template.format(**params) if params else template)
        self.template = template
        self.params = params
        return self


@lru_cache(maxsize=len(LANGUAGES))
def catalog(lang: str) -> dict[str, str]:
    if lang == "en":
        return {}
    text = resources.files("torreon").joinpath("locales").joinpath(f"{lang}.json").read_text("utf-8")
    return dict(json.loads(text))


MAX_RESTORED = 600


@lru_cache(maxsize=1)
def _patterns() -> list[tuple[re.Pattern[str], str]]:
    """Every template with values, as an expression. The most specific ones come first."""
    templates = {t for lang in LANGUAGES for t in catalog(lang) if "{" in t}
    out = []
    for t in sorted(templates, key=lambda t: (-len(re.sub(r"\{\w+\}", "", t)), t)):
        seen: set[str] = set()
        expression = ""
        for part in re.split(r"(\{\w+\})", t):
            name = part[1:-1]
            if not re.fullmatch(r"\{\w+\}", part):
                expression += re.escape(part)
            elif name in seen:
                expression += f"(?P={name})"
            else:
                seen.add(name)
                expression += f"(?P<{name}>.+?)"
        out.append((re.compile(expression, re.DOTALL), t))
    return out


def restore(text: str) -> str:
    """Recover the template of an English text that was saved with its values in place."""
    if len(text) <= MAX_RESTORED:
        for pattern, template in _patterns():
            if m := pattern.fullmatch(text):
                values = {k: Msg(v) if k == "reason" else v for k, v in m.groupdict().items()}
                return Msg(template, **values)
    return text


@contextmanager
def language(lang: str) -> Iterator[None]:
    """Use ``lang`` for everything rendered inside the block."""
    if lang not in LANGUAGES:
        raise ValueError(f"unknown language {lang!r}")
    token = _current.set(lang)
    try:
        yield
    finally:
        _current.reset(token)


def current() -> str:
    return _current.get()


def _resolve(text: str, params: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if isinstance(text, Msg):
        params = {**text.params, **params}
        text = text.template
    values = {k: _(v) if isinstance(v, Msg) else v for k, v in params.items()}
    return catalog(current()).get(text, text), values


def _(text: str, **params: Any) -> str:
    """Translate to the current language and fill in the values."""
    template, values = _resolve(text, params)
    return template.format(**values) if values else template


def _plural(n: int, one: str, many: str) -> str:
    """English may write both the same ("1 fixed", "2 fixed") where a language does not."""
    if one != many:
        return one if n == 1 else many
    key = f"{many}#many"
    return key if n != 1 and key in catalog(current()) else many


def _n(n: int, one: str, many: str, **params: Any) -> str:
    """Pick singular or plural, then translate. ``{n}`` is the number."""
    return _(_plural(n, one, many), n=n, **params)


def html(text: str, **params: Any) -> Markup:
    """``_`` for templates: escapes the text and every value that is not markup."""
    template, values = _resolve(text, params)
    safe = escape(template)
    return safe.format(**values) if values else safe


def html_n(n: int, one: str, many: str, **params: Any) -> Markup:
    return html(_plural(n, one, many), n=n, **params)
