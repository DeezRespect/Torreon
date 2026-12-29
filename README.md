<div align="center">

<img src="docs/img/logo.svg" width="88" alt="">

# Torreon

**See your domains the way an outsider does.**

[![CI](https://github.com/DeezRespect/Torreon/actions/workflows/ci.yml/badge.svg)](https://github.com/DeezRespect/Torreon/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.15-3776ab)
![License](https://img.shields.io/badge/license-MIT-3a4d44)

[Website](https://deezrespect.github.io/Torreon/) · [Sample report](https://deezrespect.github.io/Torreon/sample/report.html) · [Español](README.es.md)

</div>

Torreon is a passive web security posture tool. It looks at what a website shows to anyone, such as certificates, HTTP
headers, cookies and email records, finds the security settings that are missing or wrong, shows what someone could do with
them and explains what to fix first.

It runs on your computer, in English or Spanish. There is no account and no telemetry.

<img src="docs/img/report-summary.png" alt="Torreon report with demo data: a one-sentence verdict, the main gaps and a wall of checks by domain">

*Screenshots use demo data. The `.example` domains are invented.*

## Why it exists

Teams often have more public domains than they remember: an old campaign page, a regional shop, a forgotten subdomain. Each
one can have a certificate about to expire, a mail domain anyone can forge or missing browser protections.

Torreon answers one question about a list of domains: **what can an outsider see, and what should we fix first?**

It is meant for developers who want to check their own sites, for small teams without a security specialist, and for
people in IT risk or audit who need evidence they can trace to a control.

## What sets it apart

**It joins the issues.** A missing header says little on its own. Torreon reads six cases from the results, such as taking
over an open session or sending email that looks like yours, and works out the fewest repairs that stop each one.

<img src="docs/img/report-case.png" alt="A case with demo data: five issues allow taking over a session on one domain, and fixing two of them is enough">

**You can try the repairs first.** Tick what you plan to fix and watch the wall close, the grades rise and the cases stop.
[Try it on the project page](https://deezrespect.github.io/Torreon/#wall-h).

**It checks that a fix worked.** Scan again and compare: each issue comes back as fixed, improved, the same, worse, new or
not verified, with the evidence of both days side by side. If a site does not answer, nothing counts as fixed.

<img src="docs/img/report-changes.png" alt="Comparison with demo data: how the average moved over three scans, and what is new, worse, improved and fixed since the earlier one">

**Risks are accepted with a name and a date.** An accepted issue stays on the wall and in the score, leaves the list of
fixes and counts again when the date passes.

**It can cite Argentine regulations.** On request, each check also points to the BCRA requirements and to Decisión
Administrativa 641/2021. [What each reference means](docs/normas-argentinas.md) (in Spanish).

## Install

You need Python 3.10 or newer and Git.

```bash
pip install git+https://github.com/DeezRespect/Torreon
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

After a scan, **Check again and compare** repeats it and shows what changed, and **Try the repairs** opens the simulator:

<img src="docs/img/app-repairs.png" alt="Simulator with demo data: the average goes from 56 to 91 and four of five cases are stopped">

To try it without touching any real site, [set up the repository](#development) and run
`python examples/demo_app.py --story`. The invented sites change after the first scan, so the comparison has something to show.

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

# In Spanish, with the Argentine regulations
torreon scan yourdomain.com --lang es --norms ar --html reporte.html

# What changed since an earlier scan
torreon scan yourdomain.com --compare last.json --json last.json --html report.html

# The same with two saved reports, without scanning
torreon compare january.json june.json --html report.html

# With the risks you decided to accept
torreon scan yourdomain.com --accepted accepted.toml --fail-on high

# Every check and what it verifies
torreon checks
```

`torreon scan --help` lists all the options. There are no environment variables.

### Follow a site over time

Give `--compare` the JSON report of an earlier scan. There is no database: each JSON report also carries the numbers of the
scans before it, so the one-file command above keeps the whole history and the report shows how the score evolved.

| Result | When |
|---|---|
| Fixed | The check ran again and no longer finds the issue |
| Improved or worse | The issue is still there, with another severity. For example, DMARC went from missing to only monitoring |
| New | The check ran last time and the issue was not there |
| No earlier result | The domain is new to the list, or there was nothing to compare with |
| Not verified | The issue was there and the check could not run now. It never counts as fixed, and is compared again next time |

In CI, `--fail-on-new high` fails only when a high or critical issue is new, worse or has no earlier result, so known issues
do not block every run. There is a [weekly GitHub Actions example](examples/github/weekly-scan.yml).

### Accepted risks

Keep them in a file next to your code. Every entry needs an owner, a reason and an end date:

```toml
[[accepted]]
domain = "shop.example.com"   # or "*" for every domain
issue = "Permissions-Policy missing"
reason = "The shop uses no camera, microphone or location"
owner = "Web team"
expires = 2027-06-30
```

While it is in force, `--fail-on` ignores that issue. Torreon tells you when an entry expired or is no longer needed. In the
app, paste the same text under *Accepted risks*. There is an [example file](examples/accepted.toml).

## The report

The HTML report is one file with no scripts and no external requests. You can email it, archive it or print it to PDF.
**[Open the sample report](https://deezrespect.github.io/Torreon/sample/report.html)**, or read it as
[Markdown](docs/sample/report.md), [JSON](docs/sample/report.json) or [CSV](docs/sample/findings.csv). The
[Spanish sample](https://deezrespect.github.io/Torreon/sample/es/report.html) also cites the Argentine regulations.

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
- Control and regulation references help a risk conversation. They are not a certification or an audit opinion.
- The cases are deduced from the results. Each one says what else has to be true for it to happen.
- A comparison looks at two moments. It cannot see what happened between them.
- The simulator is a projection. It assumes that each fix is done as recommended and that nothing new shows up.
- Torreon itself has not had an independent security audit. See [SECURITY.md](SECURITY.md).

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
There are three runtime dependencies: `dnspython`, `jinja2` and `rich`, plus `tomli` on Python 3.10.

More in [architecture](docs/architecture.md) and [design](docs/design.md).

## Development

```bash
git clone https://github.com/DeezRespect/Torreon
cd Torreon
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

The tests have been run on Linux with Python 3.10 to 3.15. The CI workflow also runs them on Windows.

Contributions are welcome, and a new check takes one function and one test. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

**Ideas for later, not implemented:** DKIM and MTA-STS checks, DNSSEC and CAA records, step-by-step repair guides for
common servers, SARIF output.

## License

The code is [MIT](LICENSE) © 2026 Joaquín Hernández. The bundled fonts, Archivo and Spline Sans Mono, use the
[SIL Open Font License](src/torreon/ui/assets/fonts/).
