# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.1] - 2026-12-29

### Added

- A note next to the grades, in every readable report and in the terminal: the grade only covers these checks, an A does
  not mean the site is secure, and this is not an audit.
- With `--norms`, the report, Markdown and JSON (`regulations`) say which text of each regulation was cited, when it was
  read and that no legal or audit professional has reviewed the mapping yet.

### Changed

- The project page moved to [torreon.dev](https://torreon.dev/). It sends the security headers that Torreon checks and has
  its own `security.txt`.

### Fixed

- The Markdown report shows everything a server sends as plain text. Before, a header or a TXT record could add links,
  images, headings or table rows to it. The HTML report, the CSV and the terminal were not affected.
- Recommendations such as `include:<your-provider>` lost the part between angle brackets in Markdown.
- Control characters are removed from the CSV.

## [1.1.0] - 2026-12-29

### Added

- **What someone could do today.** Six cases that join the issues of a domain, with what allows each one and the fewest
  repairs that stop it. In the report, the terminal, Markdown and JSON (`scenarios`).
- **Try the repairs.** A simulator in the app: tick fixes and see the wall, the grades and the open cases change. The report
  shows the grade each domain would reach.
- **What changed since the last scan.** `--compare FILE` takes the JSON report of an earlier scan, including one from 1.0.
  Each issue is fixed, improved, the same, worse, new, without an earlier result or not verified, with the evidence of both
  scans. An issue only counts as fixed when its check ran again and no longer finds it. The report shows the changes on the
  wall, the cases that stopped or opened, and the evolution of the score.
- `torreon compare` does the same with two saved reports, without scanning. In the app, **Check again and compare** repeats
  a scan with one click, and the form accepts an earlier report.
- `--fail-on-new` fails in CI only for issues that are new, worse or have no earlier result.
- An example workflow for a weekly scan in GitHub Actions.
- **Accepted risks.** `--accepted FILE` reads a TOML file with an owner, a reason and an end date for each one. They stay on
  the wall and in the score, leave the plan, and no longer fail `--fail-on` until they expire.
- **Argentine regulations.** `--norms ar` cites the BCRA requirements and Decisión Administrativa 641/2021 next to each
  check. The sources are in `docs/normas-argentinas.md`.
- **Spanish.** `--lang es` for the terminal and the reports, and a language link in the app and on the project page.
- The CSV has four new columns at the end: `accepted_by`, `accepted_until`, `accepted_reason` and `change`. The status can
  also be `accepted` or `unverified`.
- The JSON has new keys: `scenarios`, `accepted_risks`, `comparison` and `history`, and `last_known` in each domain.

### Changed

- The name is written Torreon, without the accent, and every link uses the repository name with a capital T.
- The first sentence under the verdict says what someone could do today.
- The Markdown report starts with "Security posture report".

### Fixed

- A subdomain without its own DMARC record now inherits the policy of its parent domain, including `sp=`. Before, it was
  reported as unprotected.
- CSV cells that a scanned server could turn into a spreadsheet formula are written as text.

## [1.0.0] - 2026-12-29

First public release.

- 16 passive checks: TLS certificate, expiry and protocol, redirect to HTTPS, HSTS, Content Security Policy, framing,
  `nosniff`, Referrer-Policy, Permissions-Policy, cookie attributes, version disclosure, SPF, DMARC, mail servers and
  `security.txt`.
- Each issue comes with its evidence, why it matters, a fix and the related ISO/IEC 27001:2022, NIST CSF 2.0 and
  CIS Controls v8 references.
- Score from 0 to 100 and grade from A to F per domain. A domain that does not answer gets no grade.
- Three ways to use it: `torreon scan` in the terminal, `torreon serve` in the browser, and reports in HTML, JSON, CSV
  and Markdown.
- `--fail-on` for CI. It also fails when a domain cannot be assessed.
- Only public addresses are contacted, unless `--allow-private` is used.
