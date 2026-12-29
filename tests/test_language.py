"""Translations: complete, consistent, and applied to every output."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from pathlib import Path

import pytest

from conftest import bad_site, good_site
from torreon.checks import REGISTRY, ScanContext
from torreon.cli import main
from torreon.i18n import LANGUAGES, Msg, _, _n, catalog, current, html, language
from torreon.models import ScanReport
from torreon.reporting import render_csv, render_html, render_json, render_markdown
from torreon.scanner import scan_domain
from torreon.titles import ISSUES

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_translations import compare, needed  # noqa: E402


def sample() -> ScanReport:
    return ScanReport([scan_domain("weak.example", bad_site()), scan_domain("example.com", good_site())], tool_version="test")


@pytest.mark.parametrize("lang", [code for code in LANGUAGES if code != "en"])
def test_every_text_is_translated_with_the_same_values(lang):
    missing, unused, wrong = compare(needed(), catalog(lang))
    assert (missing, unused, wrong) == ([], [], [])


def test_messages_keep_their_template():
    m = Msg("Checked {domain}", domain="example.com")
    assert m == "Checked example.com"
    with language("es"):
        assert _(m) == "Revisado: example.com"
        assert _n(1, "{n} domain", "{n} domains") == "1 dominio"
        assert _("a text nobody translated") == "a text nobody translated"
    assert current() == "en" and _(m) == "Checked example.com"


def test_values_are_escaped_in_templates():
    assert html("Checked {domain}", domain="<b>") == "Checked &lt;b&gt;"


def test_an_unknown_language_is_an_error():
    with pytest.raises(ValueError), language("xx"):
        pass


def test_titles_are_the_ones_the_checks_use():
    source = "".join(p.read_text("utf-8") for p in (Path(__file__).parents[1] / "src/torreon/checks").glob("*.py"))
    for title in ISSUES:
        assert f'"{title}"' in source or title.startswith("Outdated protocol negotiated"), title
    for site, domain in ((bad_site(), "weak.example"), (good_site(), "example.com")):
        for spec in REGISTRY:
            for f in spec.fn(ScanContext(domain, site)):
                assert f.passed or ISSUES[str(f.title)] == f.check_id


def test_reports_come_out_in_the_chosen_language():
    r = sample()
    page = render_html(r, lang="es")
    assert '<html lang="es">' in page and "Qué arreglar, en orden" in page
    visible = re.sub(r"<style.*?</style>|<[^>]+>", " ", page, flags=re.S)
    for word in ("Fix", "Issue", "Domain ", "Evidence", "Recommended", "Grade", " the ", " and "):
        assert word not in visible, word
    assert "Reporte de postura de seguridad" in render_markdown(r, "es")
    text = render_csv(r, "es")
    assert text.startswith("\ufeff")  # spreadsheets need it to read the accents
    rows = list(csv.DictReader(io.StringIO(text[1:])))
    assert "No hay registro DMARC" in {row["title"] for row in rows} and {row["status"] for row in rows} == {"pass", "issue"}
    assert current() == "en"


def test_json_does_not_depend_on_the_language():
    r = sample()
    with language("es"):
        assert json.loads(render_json(r)) == json.loads(render_json(r))
        assert "No DMARC record" in render_json(r)


def test_cli_speaks_the_chosen_language(monkeypatch, capsys):
    import torreon.scanner as scanner

    monkeypatch.setattr(scanner, "LiveTransport", lambda: bad_site("weak.example"))
    assert main(["scan", "weak.example", "--lang", "es"]) == 0
    out = capsys.readouterr().out
    assert "Hoy alguien podría enviar correos en nombre de weak.example" in out and "Revisado: weak.example" in out
    assert main(["scan", "no es un dominio", "--lang", "es"]) == 1
    assert "no es un dominio válido" in capsys.readouterr().err
    assert main(["checks", "--lang", "es"]) == 0
    assert "Verifica que" in capsys.readouterr().out
