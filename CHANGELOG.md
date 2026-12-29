# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
