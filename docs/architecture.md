# Architecture

Torreon is a small pipeline with clear seams, so each part can be tested and replaced on its own.

```
CLI (cli.py)
  └─ scanner.scan()            normalise + dedupe input, run domains in a thread pool
       └─ scan_domain()        one ScanContext per domain, run every registered check
            ├─ ScanContext     lazy, memoised network reads (TLS, HTTPS, HTTP, security.txt, TXT, MX)
            │     └─ Transport protocol  ← LiveTransport (stdlib ssl/http.client + dnspython)
            │                            ← FakeTransport (tests, sample generation)
            ├─ checks/*        pure functions: ScanContext → list[Finding]
            └─ scoring         severity weights → score + grade
  └─ accepted.apply()          mark the risks someone accepted, if there is a file
  └─ compare.compare()         what changed since an earlier report, read by saved.load()
  └─ scenarios · repairs       what the issues allow together, and the score after some fixes
  └─ reporting/*               ScanReport → HTML · JSON · Markdown · CSV

ui/                            what every surface shares: view models, wording, templates, styles
  ├─ reporting/html.py         one self-contained file
  ├─ web/                      local app: form, progress and the same report
  └─ terminal.py               the wall in the terminal
```

## Design decisions

**Checks are pure functions behind a registry.** A check is decorated with `@check(id, title, category, description)`
and returns `Finding`s. It never opens a socket. This keeps checks short, readable and trivially testable, and lets
`tools/gen_checks_doc.py` produce the catalog from the code itself.

**One request per resource, failures included.** `ScanContext` memoises every network read, and also memoises
failures. Ten checks reading the homepage cause one GET; an unreachable host is contacted once, not ten times.
This keeps the tool polite and fast.

**The transport is an interface.** `LiveTransport` uses the standard library for TLS and HTTP and `dnspython` for DNS,
with conservative timeouts and a bounded response size. When certificate verification fails, it retries without
verification only to *describe* the certificate (issuer, expiry, SANs), so the report can say *why* it is untrusted.

**Only public addresses.** `LiveTransport` resolves a name once, checks that address and connects to it. Checking the
name earlier would leave two holes: a scanned site could redirect to a private host, and a name could change its answer
between the check and the connection. `--allow-private` turns the rule off.

**Passed controls are findings too.** A `Finding` with `passed=True` documents a control that is in place. Reports
show them as evidence of good practice, which matters to auditors as much as the gaps do.

**A broken check never kills a scan.** Each check runs in its own `try`; an exception becomes a scan note on that
domain, and the remaining checks still run.

**Simple, explainable scoring.** Fixed weights per severity and a cap when anything is critical. A reader can
recompute the score by hand, which builds trust in the number.

**One view model, three surfaces.** `ui/view.py` turns a finished report into rows, blocks and sentences. The report
file, the app and the terminal all use it, so they cannot disagree. It never changes scores or the data formats.

**Scenarios are rules, not attacks.** `scenarios.py` lists the issues that open each case, as routes that need all their
links. The fewest repairs come from trying every combination from small to large, which is cheap because no case has more
than a few links. Nothing is tried against the site, and a case whose checks could not run is "unknown", never "safe".

**Repairs reuse the scorer.** `repairs.py` copies the report, turns the chosen issues into passed findings and scores it
again with the same function as a scan, so the simulator cannot drift from the real rules. The project page has a small
JavaScript copy that only works on its demo data.

**Evidence decides what is fixed.** `compare.py` matches issues by title, and by degree when a check reports one problem in
several ways (no DMARC record, then one that only monitors). "Fixed" needs a result from the same check in the new scan. A
domain that did not answer, or a DNS lookup that failed, leaves its issues as "not verified", and
the last known results travel in the JSON to be compared next time.

**The JSON report is the storage.** `saved.py` reads it back with every field checked, because it can come from an older
version or from anywhere, and scores it again with today's rules. Each report also carries a line of numbers per earlier
scan, up to 100, so one file is enough to follow a site and there is no database. Averages are compared only over the
domains that got a grade both times.

**An accepted risk is still a risk.** `accepted.py` keeps it in the score and on the wall. It only leaves the plan and
`--fail-on`. An entry needs an owner, a reason and an end date, and an unknown issue title is an error, so a typo cannot
hide a problem.

**English is the key.** Checks always produce English findings, so JSON is stable and one scan can be read in any
language. `Msg` keeps the template and the values of a text to translate it later, and `restore` recovers them from a
saved report. A test compares every text in the code and the templates with the catalogue.

**Regulations are data.** A national regulation is a set of controls plus a map from checks to them in `controls.py`. It
is only cited on request, and the report says that a passed check does not mean that the regulation is met.

**The app adds no scanning logic.** `torreon serve` calls the same `scanner.scan()` as the command line. Progress is real:
`ObservedTransport` wraps the transport and records each request, and `on_done` delivers each finished domain.

**The app is local on purpose.** It uses the standard library server, listens on 127.0.0.1 only and keeps scans in
memory. It checks the `Host` and `Origin` headers, so another site open in the browser cannot start scans or read
results. It runs three scans at once and refuses more. Its own pages pass Torreon's header checks, and a test enforces that.

## Adding a check

1. Pick the module that matches the category (or create one and import it in `checks/__init__.py`).
2. Write a function decorated with `@check(...)` that reads from `ctx` and returns findings via `finding(...)` / `ok(...)`.
3. Map it to controls from `controls.py` (add new controls to `CATALOG` if needed).
4. Add a column name and a reason to `ui/explain.py` (`SHORT_NAMES` and `WHY`). A test fails if you forget.
5. Add its issue titles to `titles.py` and its texts to `locales/es.json`.
6. Place it in every regulation of `NORM_CHECKS`.
7. Add tests in `tests/test_checks.py` using the `good_site()` / `bad_site()` fixtures.
8. Run `python tools/gen_checks_doc.py` to refresh `docs/checks.md`.

## Non-goals

Torreon does not scan ports, fuzz inputs, brute-force anything or crawl sites. Those belong to authorised penetration
tests with dedicated tooling.
