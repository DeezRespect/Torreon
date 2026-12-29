"""The project page: its security headers must allow the inline code it really has, and nothing else."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
HEADERS = (DOCS / "_headers").read_text("utf-8")
PAGES = sorted(DOCS.rglob("*.html"))


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.relative_to(DOCS).as_posix())
def test_the_policy_allows_the_inline_code_of_every_page(page: Path):
    html = page.read_text("utf-8")
    code = re.findall(r"<script>(.*?)</script>", html, re.DOTALL) + re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    assert code
    for text in code:
        digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in HEADERS, "run python tools/build_site.py"
    assert " style=" not in html and not re.search(r"\son\w+=", html)  # the policy would block them


def test_the_policy_has_no_exceptions():
    assert len(PAGES) == 4
    assert "unsafe" not in HEADERS and "default-src 'none'" in HEADERS and "frame-ancestors 'none'" in HEADERS


def test_the_site_is_published_from_docs():
    lines = (ROOT / "wrangler.jsonc").read_text("utf-8").splitlines()
    config = json.loads("\n".join(line for line in lines if not line.strip().startswith("//")))
    assert config["assets"]["directory"] == "./docs"
    domain = config["routes"][0]["pattern"]
    assert f'<link rel="canonical" href="https://{domain}/">' in (DOCS / "index.html").read_text("utf-8")
    assert f"Canonical: https://{domain}/.well-known/security.txt" in (DOCS / ".well-known/security.txt").read_text("utf-8")
