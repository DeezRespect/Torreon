# Architecture

Torreón is a small pipeline with clear seams, so each part can be tested and replaced on its own.

```
CLI (cli.py)
  └─ scanner.scan()            normalise + dedupe input, run domains in a thread pool
       └─ scan_domain()        one ScanContext per domain, run every registered check
            ├─ ScanContext     lazy, memoised network reads (TLS, HTTPS, HTTP, security.txt, TXT, MX)
            │     └─ Transport protocol  ← LiveTransport (stdlib ssl/http.client + dnspython)
            │                            ← FakeTransport (tests, sample generation)
            ├─ checks/*        pure functions: ScanContext → list[Finding]
            └─ scoring         severity weights → score + grade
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

**The app adds no scanning logic.** `torreon serve` calls the same `scanner.scan()` as the command line. Progress is real:
`ObservedTransport` wraps the transport and records each request, and `on_done` delivers each finished domain.

**The app is local on purpose.** It uses the standard library server, listens on 127.0.0.1 only and keeps scans in
memory. It checks the `Host` and `Origin` headers, so another site open in the browser cannot start scans or read
results. It runs three scans at once and refuses more. Its own pages pass Torreón's header checks, and a test enforces that.

## Adding a check

1. Pick the module that matches the category (or create one and import it in `checks/__init__.py`).
2. Write a function decorated with `@check(...)` that reads from `ctx` and returns findings via `finding(...)` / `ok(...)`.
3. Map it to controls from `controls.py` (add new controls to `CATALOG` if needed).
4. Add a column name and a reason to `ui/explain.py` (`SHORT_NAMES` and `WHY`). A test fails if you forget.
5. Add tests in `tests/test_checks.py` using the `good_site()` / `bad_site()` fixtures.
6. Run `python tools/gen_checks_doc.py` to refresh `docs/checks.md`.

## Non-goals

Torreón does not scan ports, fuzz inputs, brute-force anything or crawl sites. Those belong to authorised penetration
tests with dedicated tooling.
