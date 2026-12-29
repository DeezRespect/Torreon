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
from ..accepted import InvalidAcceptance, parse
from ..checks import REGISTRY
from ..controls import NORMS
from ..i18n import LANGUAGES, _, _n, current, language
from ..models import Severity
from ..net import LiveTransport, Transport
from ..reporting import render_csv, render_html, render_json, render_markdown
from ..saved import InvalidReport, load
from ..scanner import InvalidDomain, normalize
from ..ui import asset, render, stylesheet
from ..ui.view import areas, check_list, pending_row, repair_view, report_view
from .jobs import Busy, Job, JobStore

HOST = "127.0.0.1"
MAX_BODY = 12 * 1024 * 1024  # room for the JSON report of a long list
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
    "html": ("text/html", lambda job: render_html(_finished(job), job.only, current(), job.norms)),
    "json": ("application/json", lambda job: render_json(_finished(job), job.norms)),
    "csv": ("text/csv", lambda job: render_csv(_finished(job), current(), job.norms)),
    "md": ("text/markdown", lambda job: render_markdown(_finished(job), current(), job.norms, job.only)),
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
            self.norms: tuple[str, ...] = ()
            self.accepted = self.before = ""
        else:
            self.domains = data.get("domains", [""])[0]
            self.org = data.get("org", [""])[0].strip()[:120]
            self.only = [k for k in keys if k in data.get("only", [])]
            self.norms = tuple(n for n in NORMS if n in data.get("norms", []))
            self.accepted = data.get("accepted", [""])[0].replace("\r\n", "\n").strip()
            self.before = data.get("before", [""])[0].strip()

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
            "placeholder": [pending_row(_("Your domain"), scope)],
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

    def _page(self, template: str, here: str = "", status: int = 200, **context: Any) -> None:
        """A full page. ``path`` lets the language link come back to the same place."""
        path = urlsplit(self.path).path
        if self.command == "POST" and not path.endswith("/repairs"):
            path = "/"  # the other addresses that take a form have no page of their own
        self._send(render(template, here=here, path=path, **context), status=status)

    def _message(self, status: HTTPStatus, heading: str, text: str, detail: str = "") -> None:
        self._page("app/message.html.j2", status=status, heading=_(heading), text=_(text), detail=detail)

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
        self._message(HTTPStatus.FORBIDDEN, "Request refused", "Torreon only answers its own pages on this computer.")

    def _language(self) -> str:
        """The person's choice, then the one given at start, then the browser's."""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _sep, value = part.strip().partition("=")
            if name == "torreon_language" and value in LANGUAGES:
                return value
        if self.server.lang:
            return self.server.lang
        first = self.headers.get("Accept-Language", "").split(",")[0].split("-")[0].strip().lower()
        return first if first in LANGUAGES else "en"

    def _choose_language(self, lang: str) -> None:
        target = parse_qs(urlsplit(self.path).query).get("to", ["/"])[0]
        if not re.fullmatch(r"/(?:checks|scans/[\w-]{1,32}(?:/repairs)?)?", target):
            target = "/"  # never send the browser to another site
        cookie = f"torreon_language={lang}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Strict"
        self._send("", status=HTTPStatus.SEE_OTHER, headers={"Location": target, "Set-Cookie": cookie})

    def _body(self) -> dict[str, list[str]] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self._message(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "That list is too long", "Split the domains into several scans.")
            return None
        text = self.rfile.read(length).decode("utf-8", "replace")
        return parse_qs(text, keep_blank_values=True)

    # --- Routes --------------------------------------------------------------
    def do_GET(self) -> None:
        with language(self._language()):
            self._get()

    do_HEAD = do_GET

    def do_POST(self) -> None:
        with language(self._language()):
            self._post()

    def _get(self) -> None:
        if not self._trusted():
            return self._refuse()
        path = urlsplit(self.path).path
        if path == "/":
            return self._home(Form())
        if path == "/checks":
            return self._page("app/checks.html.j2", "checks", checks=check_list(), count=len(REGISTRY))
        if m := re.fullmatch(r"/language/(" + "|".join(LANGUAGES) + ")", path):
            return self._choose_language(m[1])
        if path == "/assets/torreon.css":
            return self._send(stylesheet(embedded=False), "text/css; charset=utf-8")
        if path in STATIC:
            name, kind = STATIC[path]
            return self._send(asset(name), kind)
        if m := re.fullmatch(r"/scans/([\w-]{1,32})(/progress|/repairs|/report\.(html|json|csv|md))?", path):
            job = self.server.jobs.get(m[1])
            if job is None:
                return self._message(
                    HTTPStatus.NOT_FOUND,
                    "This scan is no longer here",
                    "Scans are kept in memory and disappear when Torreon closes. Run it again to get a new report.",
                )
            if m[2] == "/progress":
                return self._progress(job)
            if m[2] == "/repairs":
                return self._repairs(job, {"preset": ["major"]})
            return self._export(job, m[3]) if m[3] else self._scan(job)
        return self._not_found()

    def _post(self) -> None:
        if not self._trusted():
            return self._refuse()
        path = urlsplit(self.path).path
        if m := re.fullmatch(r"/scans/([\w-]{1,32})/stop", path):
            self.close_connection = True  # the body, if any, is not read
            job = self.server.jobs.get(m[1])
            if job:
                job.stop()
            return self._send("", status=HTTPStatus.SEE_OTHER, headers={"Location": f"/scans/{m[1]}"})
        if m := re.fullmatch(r"/scans/([\w-]{1,32})/again", path):
            self.close_connection = True
            job = self.server.jobs.get(m[1])
            if job is None or not job.report:
                return self._not_found()
            try:
                job = self.server.jobs.start(job.again())
            except Busy:
                return self._message(HTTPStatus.TOO_MANY_REQUESTS, "The scan did not start", self._busy())
            return self._send("", status=HTTPStatus.SEE_OTHER, headers={"Location": f"/scans/{job.id}"})
        m = re.fullmatch(r"/scans/([\w-]{1,32})/repairs(/result)?", path)
        if path not in ("/scans", "/plot") and not m:
            self.close_connection = True
            return self._not_found()
        data = self._body()
        if data is None:
            return None
        if m:
            job = self.server.jobs.get(m[1])
            return self._repairs(job, data, fragment=bool(m[2])) if job else self._not_found()
        form = Form(data)
        if path == "/plot":
            return self._send(render("app/_plot.html.j2", **form.plot()))
        targets, bad = parse_targets(form.domains)
        if bad:
            text = _n(
                len(bad),
                "This is not a valid domain. Correct it or remove it to start.",
                "These are not valid domains. Correct them or remove them to start.",
            )
            return self._home(form, text, bad, field="domains")
        if not targets:
            return self._home(form, _("Add at least one domain, such as example.com."), field="domains")
        if len(targets) > MAX_DOMAINS:
            text = _(
                "A scan takes up to {n} domains and this list has {total}. Split it in parts.", n=MAX_DOMAINS, total=len(targets)
            )
            return self._home(form, text, field="domains")
        if not form.only:
            return self._home(form, _("Choose at least one thing to check."))
        try:
            accepted = parse(form.accepted)
        except InvalidAcceptance as exc:
            return self._home(form, _(exc.args[0]), field="accepted")
        try:
            before = load(form.before) if form.before else None
        except InvalidReport as exc:
            return self._home(form, _(exc.args[0]), field="before")
        try:
            job = self.server.jobs.start(Job(targets, form.org or None, form.filter, form.norms, accepted, before))
        except Busy:
            return self._home(form, self._busy(), status=HTTPStatus.TOO_MANY_REQUESTS)
        return self._send("", status=HTTPStatus.SEE_OTHER, headers={"Location": f"/scans/{job.id}"})

    def _busy(self) -> str:
        return _n(
            self.server.jobs.max_active,
            "Torreon is already running {n} scan. Wait for it to finish, or stop it.",
            "Torreon is already running {n} scans. Wait for one to finish, or stop it.",
        )

    # --- Pages ---------------------------------------------------------------
    def _home(
        self,
        form: Form,
        error: str = "",
        invalid: list[str] | None = None,
        status: HTTPStatus = HTTPStatus.UNPROCESSABLE_ENTITY,
        field: str = "",
    ) -> None:
        """The scan form. ``field`` is the input that has to be corrected."""
        self._page(
            "app/home.html.j2",
            "home",
            status if error else HTTPStatus.OK,
            form=form,
            error=error,
            field=field,
            invalid=(invalid or [])[:20],
            all_areas=areas(),
            scans=self.server.jobs.all(),
            **form.plot(),
        )

    def _running(self, job: Job) -> dict[str, Any]:
        scope = job.scope
        count = sum(len(a.checks) for a in scope)
        return {"job": job, "scope": scope, "check_count": count, "rows": job.rows, "events": job.recent}

    def _scan(self, job: Job) -> None:
        if not job.finished:
            return self._page("app/progress.html.j2", **self._running(job))
        if job.report:
            return self._page("app/report.html.j2", job=job, **report_view(job.report, job.only, job.norms))
        if job.error:
            return self._message(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "The scan stopped with an error",
                "This is a problem in Torreon, not in the domains. The message below helps to report it.",
                job.error,
            )
        return self._message(
            HTTPStatus.OK, "You stopped this scan", "Its results were discarded. Start a new one when you are ready."
        )

    def _progress(self, job: Job) -> None:
        if job.finished:  # tells the page to load the report
            return self._send("", status=HTTPStatus.RESET_CONTENT)
        return self._send(render("app/_progress.html.j2", **self._running(job)))

    def _repairs(self, job: Job, data: dict[str, list[str]], fragment: bool = False) -> None:
        """The simulator. ``data`` holds the ticked fixes, or the preset button that was pressed."""
        if not job.report:
            return self._message(HTTPStatus.CONFLICT, "The report is not ready", "Wait until the scan finishes.")
        titles = {str(f.title): f.severity for d in job.report.domains for f in d.issues}
        preset = data.get("preset", [""])[0]
        if preset == "major":
            chosen = {t for t, s in titles.items() if s is not Severity.LOW}
        elif preset in ("all", "none"):
            chosen = set(titles) if preset == "all" else set()
        else:
            chosen = {t for t in data.get("fix", []) if t in titles}
        view = repair_view(job.report, chosen, job.only)
        if fragment:
            return self._send(render("app/_repairs.html.j2", **view))
        return self._page("app/repairs.html.j2", job=job, **view)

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

    def __init__(self, port: int, transport_factory: Callable[[], Transport] = LiveTransport, lang: str | None = None) -> None:
        super().__init__((HOST, port), Handler)
        self.lang = lang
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
