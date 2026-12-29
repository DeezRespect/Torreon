"""Build the sample report in docs/ from synthetic data (no network).

The domains use the reserved .example TLD, so they cannot be confused with
real organisations. Run:  python examples/demo_report.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from conftest import GOOD_HEADERS, FakeTransport, bad_site, good_site, tls_info  # noqa: E402
from torreon.models import ScanReport  # noqa: E402
from torreon.net import HTTPResponse, TransportError  # noqa: E402
from torreon.reporting import render_csv, render_html, render_json, render_markdown  # noqa: E402
from torreon.scanner import scan_domain  # noqa: E402


def middling(domain: str) -> FakeTransport:
    t = good_site(domain)
    headers = {k: v for k, v in GOOD_HEADERS.items() if k not in ("content-security-policy", "permissions-policy")}
    headers["strict-transport-security"] = "max-age=86400"
    t.pages[f"https://{domain}/"] = HTTPResponse(f"https://{domain}/", 200, headers, ("cart=xyz; Secure; Path=/",))
    t.pages[f"https://{domain}/.well-known/security.txt"] = HTTPResponse("", 404, {})
    t.txt_records[f"_dmarc.{domain}"] = ["v=DMARC1; p=none"]
    t.tls_result = tls_info(days_left=24)
    return t


def silent(domain: str) -> FakeTransport:
    return FakeTransport(tls_result=TransportError(f"TLS handshake with {domain}:443 failed: timed out"))


def build() -> ScanReport:
    return ScanReport(
        [
            scan_domain("portal.acme.example", good_site("portal.acme.example")),
            scan_domain("shop.acme.example", middling("shop.acme.example")),
            scan_domain("legacy.acme.example", bad_site("legacy.acme.example")),
            scan_domain("old.acme.example", silent("old.acme.example")),
        ],
        tool_version="1.0.0",
        organization="ACME (demo data)",
    )


def main() -> None:
    report = build()
    out = ROOT / "docs" / "sample"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(render_html(report), encoding="utf-8")
    (out / "report.json").write_text(render_json(report), encoding="utf-8")
    (out / "report.md").write_text(render_markdown(report), encoding="utf-8")
    (out / "findings.csv").write_text(render_csv(report), encoding="utf-8")
    print(f"Wrote sample reports to {out}")


if __name__ == "__main__":
    main()
