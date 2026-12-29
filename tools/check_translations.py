"""List the texts that have no translation yet, and translations nobody uses.

Run:  python tools/check_translations.py
The test suite runs the same comparison.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from torreon.checks import REGISTRY  # noqa: E402
from torreon.controls import CATALOG  # noqa: E402
from torreon.net import PRIVATE_NOTE  # noqa: E402
from torreon.repairs import REPAIRED  # noqa: E402
from torreon.scenarios import SCENARIOS  # noqa: E402
from torreon.titles import ISSUES  # noqa: E402
from torreon.ui.explain import AREA_NAMES, SHORT_NAMES, WHY, WHY_FINDING  # noqa: E402
from torreon.ui.view import GONE, STATE_NAMES, STATUS_NAMES, STATUS_NOTES  # noqa: E402

CALLS = {"_": 1, "Msg": 1, "_n": 3, "_message": 3}
SITE = ROOT / "tools" / "site"


def _texts(node: ast.expr) -> set[str]:
    """The text itself, or both sides of a conditional."""
    if isinstance(node, ast.IfExp):
        return _texts(node.body) | _texts(node.orelse)
    return {node.value} if isinstance(node, ast.Constant) and isinstance(node.value, str) else set()


def from_python(*paths: Path) -> set[str]:
    out: set[str] = set()
    for path in paths:
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                for arg in node.args[: CALLS.get(name, 0)]:
                    out |= _texts(arg)
                # Checks pass the title, evidence and recommendation as plain text.
                if name in ("finding", "ok"):
                    for arg in node.args[1:]:
                        nodes = [arg.body, arg.orelse] if isinstance(arg, ast.IfExp) else [arg]
                        out |= {n.value for n in nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)}
                if name in ("InvalidAcceptance", "InvalidReport"):
                    out |= {a.value for a in node.args if isinstance(a, ast.Constant)}
            if isinstance(node, ast.Assign) and [getattr(t, "id", "") for t in node.targets] == ["rec"]:
                out |= _texts(node.value)
    return out


def from_templates(folder: Path) -> set[str]:
    out: set[str] = set()
    for path in folder.rglob("*.j2"):
        text = path.read_text("utf-8")
        for m in re.finditer(r"""\b_\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""", text):
            out.add(ast.literal_eval(m[1]))
        for m in re.finditer(r"""\b_n\(.*?,\s*("(?:[^"\\]|\\.)*"),\s*("(?:[^"\\]|\\.)*")""", text):
            out |= {ast.literal_eval(m[1]), ast.literal_eval(m[2])}
    return out


def from_data() -> set[str]:
    out = {REPAIRED, "{host}: {address} " + PRIVATE_NOTE, *ISSUES, *STATE_NAMES.values(), GONE}
    out |= {*STATUS_NAMES.values(), *STATUS_NOTES.values()}
    out |= {t for c in REGISTRY for t in (c.title, c.description)} | {c.name for c in CATALOG.values()}
    out |= {*AREA_NAMES, *AREA_NAMES.values(), *SHORT_NAMES.values(), *WHY.values(), *WHY_FINDING.values()}
    out |= {t for s in SCENARIOS for t in (s.title, s.story, s.condition, s.claim)}
    return {
        t
        for t in out
        if not t.startswith("Outdated protocol negotiated (TLS") and not t.startswith("Outdated protocol negotiated (SSL")
    }


# Identical in every language, or made only of values.
SAME = re.compile(r"^(\{\w+\}|[\W\d]*|TLS|SPF|DMARC|HSTS|Cookies|security\.txt|X-[\w-]+: \w+|error|ar|en|es|)$")


def needed() -> set[str]:
    code = [p for p in (ROOT / "src" / "torreon").rglob("*.py") if p.name != "i18n.py"]
    found = from_python(*code) | from_templates(ROOT / "src" / "torreon") | from_data()
    return {t for t in found if not SAME.match(t)}


def compare(want: set[str], have: dict[str, str]) -> tuple[list[str], list[str], list[str]]:
    def fields(text: str) -> list[str]:
        return sorted(set(re.findall(r"\{\w+\}", text)))

    wrong = [t for t in want & set(have) if fields(t) != fields(have[t])]
    spare = {t for t in have if t.removesuffix("#many") not in want}
    return sorted(want - set(have)), sorted(spare), sorted(wrong)


def main() -> int:
    status = 0
    for name, want, file in (
        ("package", needed(), ROOT / "src" / "torreon" / "locales" / "es.json"),
        ("page", (from_templates(SITE) | from_python(ROOT / "tools" / "build_site.py")) - needed(), SITE / "es.json"),
    ):
        missing, unused, wrong = compare({t for t in want if not SAME.match(t)}, json.loads(file.read_text("utf-8")))
        for label, items in (("missing", missing), ("unused", unused), ("different values", wrong)):
            for t in items:
                print(f"{name}, {label}: {t!r}")
                status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
