"""Local web app over the same scanner the command line uses.

It listens on the loopback address only and has no accounts, so it refuses
requests that were not made by its own pages (other sites open in the browser,
or a hostname pointed at 127.0.0.1).
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .. import __version__
from ..checks import REGISTRY
from ..net import LiveTransport, Transport
from ..reporting import render_csv, render_html, render_json, render_markdown
from ..scanner import InvalidDomain, normalize
from ..ui import asset, render, stylesheet
from ..ui.view import areas, catalog, pending_row, plural, report_view
from .jobs import Busy, Job, JobStore

HOST = "127.0.0.1"
MAX_BODY = 512 * 1024
MAX_DOMAINS = 200
PREVIEW_ROWS = 12
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # "no-referrer" would hide the Origin this app checks
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
STATIC = {
    "/assets/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/assets/mark.svg": ("mark.svg", "image/svg+xml"),
    "/assets/fonts/archivo.woff2": ("fonts/archivo.woff2", "font/woff2"),
    "/assets/fonts/spline-sans-mono-400.woff2": ("fonts/spline-sans-mono-400.woff2", "font/woff2"),
    "/assets/fonts/spline-sans-mono-600.woff2": ("fonts/spline-sans-mono-600.woff2", "font/woff2"),
}
EXPORTS: dict[str, tuple[str, Callable[[Job], str]]] = {
    "html": ("text/html", lambda job: render_html(_finished(job), job.only)),
    "json": ("application/json", lambda job: render_json(_finished(job))),
    "csv": ("text/csv", lambda job: render_csv(_finished(job))),
    "md": ("text/markdown", lambda job: render_markdown(_finished(job))),
}


def _finished(job: Job) -> Any:
    assert job.report is not None
    return job.report


def parse_targets(text: str) -> tuple[list[str], list[str]]:
    """Split pasted text into valid domains and rejected entries, both without repeats."""
    good: dict[str, None] = {}
    bad: dict[str, None] = {}
    for line in text.splitlines():
        for item in re.split(r"[,;]", line.split("#", 1)[0]):
            try:
                good.update(dict.fromkeys([normalize(word) for word in item.split()]))
            except InvalidDomain:
                bad[item.strip()[:120]] = None
    return list(good), list(bad)


class Form:
    """The scan form as submitted. Unknown areas are ignored."""

    def __init__(self, data: dict[str, list[str]] | None = None) -> None:
        keys = [a.key for a in areas()]
        if data is None:
            self.domains, self.org, self.only = "", "", keys
        else:
            self.domains = data.get("domains", [""])[0]
            self.org = data.get("org", [""])[0].strip()[:120]
            self.only = [k for k in keys if k in data.get("only", [])]

    @property
    def filter(self) -> set[str] | None:
        """The scanner's ``only`` argument: nothing to filter when every area is on."""
        return None if len(self.only) == len(areas()) else set(self.only)

    def plot(self) -> dict[str, Any]:
        targets, bad = parse_targets(self.domains)
        scope = areas(self.filter) if self.only else []
        rows = [pending_row(t, scope) for t in targets[:PREVIEW_ROWS]]
        return {
            "scope": scope,
            "check_count": sum(len(a.checks) for a in scope),
            "rows": rows,
            "total": len(targets),
            "limit": MAX_DOMAINS,
            "placeholder": [pending_row("Your domain", scope)],
            "bad": bad,
        }


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = f"Torreon/{__version__}"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    # --- Responses -----------------------------------------------------------
    def _send(
        self, body: str | bytes, kind: str = "text/html; charset=utf-8", status: int = 200, headers: dict[str, str] | None = None
    ) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for k, v in {"Cache-Control": "no-store", **SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _message(self, status: HTTPStatus, heading: str, text: str, detail: str = "") -> None:
        self._send(render("app/message.html.j2", here="", heading=heading, text=text, detail=detail), status=status)

    def _not_found(self) -> None:
        self._message(HTTPStatus.NOT_FOUND, "Nothing at this address", "Check the link, or start a new scan.")

    # --- Guards --------------------------------------------------------------
    def _trusted(self) -> bool:
        """Only this app's own address may be used, and only its own pages may post."""
        allowed = self.server.addresses
        if self.headers.get("Host", "").lower() not in allowed:
            return False
        if self.command == "POST":
            origin = self.headers.get("Origin")
            if origin and origin.lower() not in {f"http://{a}" for a in allowed}:
                return False
            return self.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none")
        return True

    def _refuse(self) -> None:
        self.close_connection = True
        self._message(HTTPStatus.FORBIDDEN, "Request refused", "Torreón only answers its own pages on this computer.")

    def _form(self) -> Form | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self._message(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "That list is too long", "Split the domains into several scans.")
            return None
        text = self.rfile.read(length).decode("utf-8", "replace")
        return Form(parse_qs(text, keep_blank_values=True))

    # --- Routes --------------------------------------------------------------
    def do_GET(self) -> None:
        if not self._trusted():
            return self._refuse()
        path = urlsplit(self.path).path
        if path == "/":
            return self._home(Form())
        if path == "/checks":
            return self._send(render("app/checks.html.j2", here="checks", catalog=catalog(), count=len(REGISTRY)))
        if path == "/assets/torreon.css":
            return self._send(stylesheet(embedded=False), "text/css; charset=utf-8")
        if path in STATIC:
            name, kind = STATIC[path]
            return self._send(asset(name), kind)
        if m := re.fullmatch(r"/scans/([\w-]{1,32})(/progress|/report\.(html|json|csv|md))?", path):
            job = self.server.jobs.get(m[1])
            if job is None:
                return self._message(
                    HTTPStatus.NOT_FOUND,
                    "This scan is no longer here",
                    "Scans are kept in memory and disappear when Torreón closes. Run it again to get a new report.",
                )
            if m[2] == "/progress":
                return self._progress(job)
            return self._export(job, m[3]) if m[3] else self._scan(job)
        return self._not_found()

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if not self._trusted():
            return self._refuse()
        path = urlsplit(self.path).path
        if m := re.fullmatch(r"/scans/([\w-]{1,32})/stop", path):
            self.close_connection = True  # the body, if any, is not read
            job = self.server.jobs.get(m[1])
            if job:
                job.stop()
            return self._send("", status=HTTPStatus.SEE_OTHER, headers={"Location": f"/scans/{m[1]}"})
        if path not in ("/scans", "/plot"):
            self.close_connection = True
            return self._not_found()
        form = self._form()
        if form is None:
            return None
        if path == "/plot":
            return self._send(render("app/_plot.html.j2", **form.plot()))
        targets, bad = parse_targets(form.domains)
        if bad:
            what = "This is not a valid domain" if len(bad) == 1 else "These are not valid domains"
            return self._home(form, f"{what}. Correct or remove {'it' if len(bad) == 1 else 'them'} to start.", bad)
        if not targets:
            return self._home(form, "Add at least one domain, such as example.com.")
        if len(targets) > MAX_DOMAINS:
            return self._home(
                form, f"A scan takes up to {MAX_DOMAINS} domains and this list has {len(targets)}. Split it in parts."
            )
        if not form.only:
            return self._home(form, "Choose at least one thing to check.")
        try:
            job = self.server.jobs.start(Job(targets, form.org or None, form.filter))
        except Busy:
            text = (
                f"Torreón is already running {plural(self.server.jobs.max_active, 'scan')}. Wait for one to finish, or stop it."
            )
            return self._home(form, text, status=HTTPStatus.TOO_MANY_REQUESTS)
        return self._send("", status=HTTPStatus.SEE_OTHER, headers={"Location": f"/scans/{job.id}"})

    # --- Pages ---------------------------------------------------------------
    def _home(
        self, form: Form, error: str = "", invalid: list[str] | None = None, status: HTTPStatus = HTTPStatus.UNPROCESSABLE_ENTITY
    ) -> None:
        body = render(
            "app/home.html.j2",
            here="home",
            form=form,
            error=error,
            busy=status is HTTPStatus.TOO_MANY_REQUESTS,
            invalid=(invalid or [])[:20],
            all_areas=areas(),
            scans=self.server.jobs.all(),
            **form.plot(),
        )
        self._send(body, status=status if error else HTTPStatus.OK)

    def _running(self, job: Job) -> dict[str, Any]:
        scope = job.scope
        count = sum(len(a.checks) for a in scope)
        return {"job": job, "scope": scope, "check_count": count, "rows": job.rows, "events": job.recent}

    def _scan(self, job: Job) -> None:
        if not job.finished:
            return self._send(render("app/progress.html.j2", here="", **self._running(job)))
        if job.report:
            return self._send(render("app/report.html.j2", here="", job=job, **report_view(job.report, job.only)))
        if job.error:
            return self._message(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "The scan stopped with an error",
                "This is a problem in Torreón, not in the domains. The message below helps to report it.",
                job.error,
            )
        return self._message(
            HTTPStatus.OK, "You stopped this scan", "Its results were discarded. Start a new one when you are ready."
        )

    def _progress(self, job: Job) -> None:
        if job.finished:  # tells the page to load the report
            return self._send("", status=HTTPStatus.RESET_CONTENT)
        return self._send(render("app/_progress.html.j2", **self._running(job)))

    def _export(self, job: Job, kind: str) -> None:
        if not job.report:
            return self._message(HTTPStatus.CONFLICT, "The report is not ready", "Wait until the scan finishes.")
        content_type, renderer = EXPORTS[kind]
        name = f"torreon-{job.started:%Y%m%d-%H%M}.{kind}"
        disposition = {"Content-Disposition": f'attachment; filename="{name}"'}
        return self._send(renderer(job), f"{content_type}; charset=utf-8", headers=disposition)

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the terminal quiet; the page shows what is happening."""


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option would let a second program take over the same port.
    allow_reuse_address = os.name != "nt"

    def __init__(self, port: int, transport_factory: Callable[[], Transport] = LiveTransport) -> None:
        super().__init__((HOST, port), Handler)
        self.jobs = JobStore(transport_factory)
        self.port = self.server_address[1]
        self.addresses = {f"{HOST}:{self.port}", f"localhost:{self.port}"}

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A closed tab cuts its connection. That is not an error worth printing."""
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}/"
