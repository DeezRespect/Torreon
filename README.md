<div align="center">

<img src="docs/img/logo.svg" width="88" alt="">

# Torreón

**See your domains the way an outsider does.**

[![CI](https://github.com/DeezRespect/torreon/actions/workflows/ci.yml/badge.svg)](https://github.com/DeezRespect/torreon/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.15-3776ab)
![License](https://img.shields.io/badge/license-MIT-3a4d44)

[Website](https://deezrespect.github.io/torreon/) · [Sample report](https://deezrespect.github.io/torreon/sample/report.html) · [Español](README.es.md)

</div>

Torreón is a passive web security posture tool. It looks at what a website shows to anyone, such as certificates, HTTP
headers, cookies and email records, finds the security settings that are missing or wrong, and explains what to fix first.

It runs on your computer. There is no account and no telemetry.

<img src="docs/img/report-summary.png" alt="Torreón report with demo data: a one-sentence verdict, the main gaps and a wall of checks by domain">

*Screenshots use demo data. The `.example` domains are invented.*

## Why it exists

Teams often have more public domains than they remember: an old campaign page, a regional shop, a forgotten subdomain. Each
one can have a certificate about to expire, a mail domain anyone can forge or missing browser protections.

Torreón answers one question about a list of domains: **what can an outsider see, and what should we fix first?**

It is meant for developers who want to check their own sites, for small teams without a security specialist, and for
people in IT risk or audit who need evidence they can trace to a control.

## Install

You need Python 3.10 or newer and Git.

```bash
pip install git+https://github.com/DeezRespect/torreon
```

If your system blocks global installs, use [pipx](https://pipx.pypa.io) (`pipx install git+https://…`) or a virtual
environment.

## First scan

```bash
torreon scan yourdomain.com
```

Only scan domains you own or have permission to review.

> **Windows:** if the terminal does not recognise `torreon`, type `python -m torreon` instead. It works for every command.

## In the browser

```bash
torreon serve
```

This opens a local app where you paste domains, watch the scan, read the report and download it. Only your computer can
open it, and scans disappear when you close it.

| New scan | Scan in progress |
|---|---|
| <img src="docs/img/app-new-scan.png" alt="Form with four demo domains and one empty row of the wall per domain"> | <img src="docs/img/app-progress.png" alt="Finished domains appear as rows of the wall while the others are checked"> |

To try it without touching any real site, [set up the repository](#development) and run `python examples/demo_app.py`.

## In the terminal

<img src="docs/img/cli.png" alt="Terminal output with demo data: one row of blocks per domain, with grade, score and counts">

```bash
# Several domains from a file, with every report format
torreon scan -f examples/domains.txt --org "Your company" \
  --html report.html --json report.json --md report.md --csv findings.csv

# Only some checks, by area or ID
torreon scan yourdomain.com --only email,TRN-001

# In CI: exit code 2 if there is a high or critical issue, or if the domain does not answer
torreon scan yourdomain.com --fail-on high --quiet

# Every check and what it verifies
torreon checks
```

`torreon scan --help` lists all the options. There are no configuration files or environment variables.

## The report

The HTML report is one file with no scripts and no external requests. You can email it, archive it or print it to PDF.
**[Open the sample report](https://deezrespect.github.io/torreon/sample/report.html)**, or read it as
[Markdown](docs/sample/report.md), [JSON](docs/sample/report.json) or [CSV](docs/sample/findings.csv).

Each issue keeps five things apart: what was observed, the evidence, why it matters, what to do and which controls it
relates to.

<img src="docs/img/report-finding.png" alt="A finding with demo data: evidence, why it matters, recommended action and related controls">

## What it checks

| Area | Checks |
|---|---|
| Transport security | Trusted certificate, expiry, TLS 1.2 or newer, redirect to HTTPS, HSTS |
| HTTP security headers | Content Security Policy, framing, `nosniff`, Referrer-Policy, Permissions-Policy |
| Cookies | `Secure`, `HttpOnly` and `SameSite` on the cookies of the home page |
| Information disclosure | Software versions in response headers |
| Email authentication | SPF, DMARC and mail servers |
| Security governance | `security.txt` with a contact and a valid date |

The [check catalog](docs/checks.md) lists all 16 with their references to ISO/IEC 27001:2022, NIST CSF 2.0 and
CIS Controls v8.

**Score.** Each domain starts at 100 and loses 40 points per critical issue, 15 per high, 5 per medium and 2 per low. A
critical issue caps the score at 59. A starts at 90, B at 80, C at 70 and D at 60. A domain that does not answer gets no
grade.

## Limits

- It is **not a penetration test** and does not replace one. It does not scan ports, send payloads or log in.
- It sees the home page and public DNS records. It cannot see other pages, code, or anything behind a login.
- A good grade means these 16 checks went well. **It does not mean the site is secure.**
- Results describe one moment and one place on the internet. A CDN or firewall can answer differently to someone else.
- Read each finding in context. A missing header matters less on a static page than on an online bank.
- Control references help a risk conversation. They are not a certification or an audit opinion.
- Torreón itself has not had an independent security audit. See [SECURITY.md](SECURITY.md).

## How it works

```
domains ─▶ scanner ─▶ checks ─▶ findings ─▶ score ─▶ report, app, terminal
                        │
                 ScanContext: each resource is requested once per domain
                        │
                 Transport: TLS, HTTP and DNS, public addresses only
```

Checks are small functions that never touch the network, so the tests run offline in about a second. The report, the
app and the terminal share one view model, so they always say the same thing. The app uses Python's standard library.
There are three runtime dependencies: `dnspython`, `jinja2` and `rich`.

More in [architecture](docs/architecture.md) and [design](docs/design.md).

## Development

```bash
git clone https://github.com/DeezRespect/torreon
cd torreon
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

The tests have been run on Linux with Python 3.10 to 3.15. The CI workflow also runs them on Windows.

Contributions are welcome, and a new check takes one function and one test. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

**Ideas for later, not implemented:** DKIM and MTA-STS checks, DNSSEC and CAA records, comparing two reports, SARIF output.

## License

The code is [MIT](LICENSE) © 2026 Joaquín Hernández. The bundled fonts, Archivo and Spline Sans Mono, use the
[SIL Open Font License](src/torreon/ui/assets/fonts/).
