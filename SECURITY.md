# Security policy

## Reporting a vulnerability in Torreon

Please **do not open a public issue**. Use GitHub's private form:
[report a vulnerability](https://github.com/DeezRespect/Torreon/security/advisories/new). Include the version, the steps to
reproduce it and what an attacker could gain.

Torreon is maintained by one person in their spare time. Reports are read and answered as soon as possible, but there is no
guaranteed response time. Reporters are credited in the changelog unless they prefer not to be.

Only the latest release receives fixes.

## Scope

In scope: anything that could harm the person running Torreon. For example:

- unsafe handling of what a scanned server sends, including report or terminal injection;
- requests to private or local addresses without `--allow-private`;
- another website being able to start scans or read results through the local app.

Out of scope: problems found on third-party domains with Torreon. Report those to the owner of the domain, ideally through
their `security.txt`.

## What protects you when you run it

- It connects only to public addresses. The check runs on the resolved address, so it also covers redirects.
- Every request has a timeout, and responses are read up to 32 KB.
- The app listens on 127.0.0.1 only, rejects requests from other origins, and limits scans and domains.
- Evidence is escaped in HTML and Markdown, and stripped of control characters in the CSV and the terminal.
- Reports are saved only where you ask. Torreon sends nothing to its author and has no telemetry.

Reports can contain details that help an attacker, such as software versions. Share them with care.

These measures have automated tests, but **Torreon has not had an independent security audit**.
