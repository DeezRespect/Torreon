"""The local app, driven over HTTP with an in-memory transport."""

from __future__ import annotations

import http.client
import json
import re
import threading
import time
from collections.abc import Iterator
from urllib.parse import urlencode, urlsplit

import pytest

from conftest import FakeTransport, bad_site, good_site
from torreon.checks import ScanContext
from torreon.checks.headers import clickjacking, csp, nosniff, permissions, referrer
from torreon.net import HTTPResponse, TransportError
from torreon.web import Server
from torreon.web.jobs import MAX_ACTIVE, MAX_KEPT, Busy, Job, JobStore
from torreon.web.server import MAX_DOMAINS, Form, parse_targets

ALL = [("only", k) for k in ("transport", "headers", "cookies", "disclosure", "email", "governance")]


class Sites:
    """good.example passes, weak.example does not, and anything else is silent."""

    def __init__(self, gate: threading.Event | None = None) -> None:
        self.gate = gate

    def _site(self, host: str) -> FakeTransport:
        if self.gate:
            self.gate.wait(5)
        build = {"good.example": good_site, "weak.example": bad_site}.get(host)
        return build(host) if build else FakeTransport(tls_result=TransportError("timed out"))

    def tls(self, host, port=443):
        return self._site(host).tls(host, port)

    def get(self, url):
        return self._site(urlsplit(url).hostname or "").get(url)

    def txt(self, name):
        return self._site(name.removeprefix("_dmarc.")).txt(name)

    def mx(self, name):
        return self._site(name).mx(name)


class Client:
    def __init__(self, server: Server) -> None:
        self.server = server

    def __call__(self, method: str, path: str, form=None, headers=None) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=5)
        body = urlencode(form) if form is not None else None
        base = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
        conn.request(method, path, body, {**base, **(headers or {})})
        r = conn.getresponse()
        data = r.read().decode("utf-8")
        conn.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data

    def scan(self, domains: str, areas=ALL, org: str = "") -> str:
        status, headers, _ = self("POST", "/scans", [("domains", domains), ("org", org), *areas])
        assert status == 303
        return headers["location"]

    def finished(self, path: str) -> str:
        for _ in range(100):
            if self("GET", f"{path}/progress")[0] == 205:
                return self("GET", path)[2]
            time.sleep(0.02)
        raise AssertionError("the scan did not finish")


@pytest.fixture
def gate() -> threading.Event:
    return threading.Event()


@pytest.fixture
def app(gate) -> Iterator[Client]:
    server = Server(0, transport_factory=lambda: Sites(gate))
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield Client(server)
    gate.set()
    server.shutdown()
    server.server_close()


def test_targets_accept_what_people_paste():
    good, bad = parse_targets("https://Good.example/x\nweak.example, good.example; a.example b.example\n# note\n\nnot a domain\n")
    assert good == ["good.example", "weak.example", "a.example", "b.example"]
    assert bad == ["not a domain"]


def test_form_only_filters_when_an_area_is_off():
    assert Form({"only": [k for _, k in ALL]}).filter is None
    assert Form({"only": ["email", "nonsense"]}).filter == {"email"}


def test_full_flow_from_form_to_report_and_exports(app, gate):
    assert "None yet" in app("GET", "/")[2]
    path = app.scan("weak.example\ngood.example", org="ACME <Corp>")
    page = app("GET", path)[2]
    assert "Checking 2 domains" in page and 'http-equiv="refresh"' in page  # works without scripts too
    assert app("GET", f"{path}/report.json")[0] == 409
    gate.set()
    page = app.finished(path)
    assert "5 high-severity issues on 1\u00a0of\u00a02 domains" in page
    assert "ACME &lt;Corp&gt;" in page and "ACME <Corp>" not in page
    ids = re.findall(r'\sid="([^"]+)"', page)
    assert len(ids) == len(set(ids)) and set(re.findall(r'href="#([^"]+)"', page)) <= set(ids)
    assert "5 high-severity issues" in app("GET", "/")[2]

    status, headers, body = app("GET", f"{path}/report.json")
    assert status == 200 and "attachment" in headers["content-disposition"]
    assert [d["domain"] for d in json.loads(body)["domains"]] == ["weak.example", "good.example"]
    assert app("GET", f"{path}/report.html")[2].startswith("<!DOCTYPE html>")
    assert app("GET", f"{path}/report.csv")[2].startswith("domain,check_id")
    assert app("GET", f"{path}/report.md")[2].startswith("# Security posture report")


def test_progress_lists_the_requests_that_were_made(app, gate):
    path = app.scan("good.example")
    for _ in range(100):
        body = app("GET", f"{path}/progress")[2]
        if "good.example:443" in body:
            break
        time.sleep(0.02)
    assert "good.example:443" in body and "waiting" in body and "Checking" in body
    gate.set()
    app.finished(path)
    job = app.server.jobs.all()[0]
    assert {e.kind for e in job.events} == {"TLS", "GET", "TXT", "MX"}
    assert all(e.state != "open" for e in job.events)


def test_partial_scan_shows_only_the_chosen_area(app, gate):
    gate.set()
    page = app.finished(app.scan("weak.example", areas=[("only", "email")]))
    assert "This scan ran 3 of 16 checks. Areas: Email authentication." in page
    assert "HSTS" not in page


@pytest.mark.parametrize(
    "form, message",
    [
        ([("domains", ""), *ALL], "Add at least one domain"),
        ([("domains", "good.example\nnot a domain"), *ALL], "This is not a valid domain"),
        ([("domains", "good.example")], "Choose at least one thing to check"),
    ],
)
def test_form_errors_keep_what_was_typed(app, form, message):
    status, _, body = app("POST", "/scans", form)
    assert status == 422 and message in body and form[0][1].split("\n")[0] in body
    assert app.server.jobs.all() == []


def test_preview_draws_one_row_per_valid_domain(app):
    body = app("POST", "/plot", [("domains", "good.example\nnope"), ("only", "email")])[2]
    assert "1 domain. 3 checks" in body and body.count("is-pending") == 3
    assert "Not a valid domain:" in body and "<html" not in body
    assert "Choose at least one thing" in app("POST", "/plot", [("domains", "good.example")])[2]


def test_other_sites_and_hostnames_are_refused(app):
    form = [("domains", "good.example"), *ALL]
    assert app("GET", "/", headers={"Host": "evil.example"})[0] == 403
    assert app("POST", "/scans", form, {"Origin": "https://evil.example"})[0] == 403
    assert app("POST", "/scans", form, {"Origin": "null"})[0] == 403
    assert app("POST", "/scans", form, {"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert app.server.jobs.all() == []
    own = {"Origin": f"http://127.0.0.1:{app.server.port}", "Sec-Fetch-Site": "same-origin"}
    assert app("POST", "/scans", form, own)[0] == 303


def test_oversized_lists_and_unknown_pages(app):
    assert app("POST", "/scans", [], {"Content-Length": "99999999"})[0] == 413
    assert app("GET", "/nope")[0] == 404
    assert app("GET", "/assets/../jobs.py")[0] == 404
    status, _, body = app("GET", "/scans/missing")
    assert status == 404 and "This scan is no longer here" in body
    assert app("HEAD", "/")[2] == ""


def test_a_crash_is_reported_and_the_app_keeps_running(app, gate, monkeypatch):
    import torreon.web.jobs as jobs

    def boom(*a, **k):
        raise RuntimeError("bug <b>")

    monkeypatch.setattr(jobs, "scan", boom)
    page = app.finished(app.scan("good.example"))
    assert "The scan stopped with an error" in page and "bug &lt;b&gt;" in page
    assert app("GET", "/")[0] == 200


def test_assets_are_served(app):
    status, headers, css = app("GET", "/assets/torreon.css")
    assert status == 200 and headers["content-type"].startswith("text/css")
    for url in re.findall(r"url\((/[^)]+)\)", css) + ["/assets/app.js", "/assets/mark.svg"]:
        conn = http.client.HTTPConnection("127.0.0.1", app.server.port)
        conn.request("GET", url)
        assert conn.getresponse().status == 200
        conn.close()
    assert "What Torreon checks" in app("GET", "/checks")[2]


def test_the_app_passes_its_own_header_checks(app):
    _, headers, body = app("GET", "/")
    page = HTTPResponse("https://self.example/", 200, headers)
    ctx = ScanContext("self.example", FakeTransport(pages={"https://self.example/": page}))
    for fn in (csp, clickjacking, nosniff, referrer, permissions):
        assert all(f.passed for f in fn(ctx)), fn.__name__
    assert " style=" not in body and "<style" not in body  # the policy would block inline styles


def test_running_scans_are_limited(app, gate):
    paths = [app.scan("good.example") for _ in range(MAX_ACTIVE)]
    status, _, body = app("POST", "/scans", [("domains", "weak.example"), *ALL])
    assert status == 429 and "already running 3 scans" in body and "weak.example" in body
    assert len(app.server.jobs.all()) == MAX_ACTIVE
    gate.set()
    for path in paths:
        app.finished(path)
    assert app.finished(app.scan("weak.example"))  # there is room again


def test_simultaneous_requests_cannot_pass_the_limit(gate):
    store = JobStore(lambda: Sites(gate))
    refused = []

    def start():
        try:
            store.start(Job(["good.example"]))
        except Busy:
            refused.append(1)

    threads = [threading.Thread(target=start) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    gate.set()
    assert len(store.all()) == MAX_ACTIVE and len(refused) == 40 - MAX_ACTIVE


def test_old_finished_scans_make_room():
    store = JobStore(lambda: Sites())
    for _ in range(MAX_KEPT + 5):
        job = store.start(Job(["good.example"], only={"email"}))
        while not job.finished:
            time.sleep(0.001)
    assert len(store.all()) == MAX_KEPT and store.all()[0] is job


def test_a_scan_can_be_stopped(app, gate):
    path = app.scan("good.example\nweak.example\na.example\nb.example\nc.example\nd.example")
    assert "Stop scan" in app("GET", path)[2]
    assert app("POST", f"{path}/stop", [], {"Origin": "https://evil.example"})[0] == 403
    assert app("POST", f"{path}/stop", [])[0] == 303
    page = app("GET", path)[2]
    assert "Stopping" in page and "Stop scan" not in page
    gate.set()
    assert "You stopped this scan" in app.finished(path)
    job = app.server.jobs.all()[0]
    assert job.report is None and job.requests <= 5  # only what was already on its way
    assert app("GET", f"{path}/report.json")[0] == 409


def test_long_lists_are_refused_before_scanning(app):
    many = "\n".join(f"site-{i}.example" for i in range(MAX_DOMAINS + 1))
    status, _, body = app("POST", "/scans", [("domains", many), *ALL])
    assert status == 422 and "up to 200 domains and this list has 201" in body
    preview = app("POST", "/plot", [("domains", many), *ALL])[2]
    assert "201 domains" in preview and preview.count('<tr role="row">') == 12


def test_simulator_closes_the_wall_with_the_chosen_repairs(app, gate):
    gate.set()
    path = app.scan("weak.example\ngood.example")
    page = app.finished(path)
    assert f'href="{path}/repairs"' in page
    page = app("GET", f"{path}/repairs")[2]
    assert "Close the wall" in page and "is-fixed" in page  # starts with the main repairs
    nothing = app("POST", f"{path}/repairs/result", [])[2]
    assert "is-fixed" not in nothing and "<b>50</b>" in nothing and "<html" not in nothing
    everything = app("POST", f"{path}/repairs", [("preset", "all")])[2]
    assert "<b>100</b>" in everything and "stopped" in everything
    one = app("POST", f"{path}/repairs/result", [("fix", "No DMARC record"), ("fix", "<script>")])[2]
    assert one.count("is-fixed") == 1 and "<script>" not in one
    assert app("POST", "/scans/missing/repairs", [])[0] == 404


def test_simulator_waits_for_the_scan(app, gate):
    path = app.scan("weak.example")
    assert app("GET", f"{path}/repairs")[0] == 409


def test_language_can_be_changed_and_never_leaves_the_app(app):
    assert '<html lang="en">' in app("GET", "/")[2]
    assert '<html lang="es">' in app("GET", "/", headers={"Accept-Language": "es-AR,es;q=0.9,en;q=0.8"})[2]
    assert '<html lang="en">' in app("GET", "/", headers={"Accept-Language": "de-DE,es;q=0.9"})[2]
    status, headers, _ = app("GET", "/language/es?to=/checks")
    assert status == 303 and headers["location"] == "/checks"
    cookie = headers["set-cookie"].split(";")[0]
    assert "Qué revisa Torreon" in app("GET", "/checks", headers={"Cookie": cookie, "Accept-Language": "en"})[2]
    for target in ("//evil.example", "https://evil.example", "/\\evil.example", "/checks%0d%0aX:1"):
        assert app("GET", f"/language/es?to={target}")[1]["location"] == "/"
    assert app("GET", "/language/xx")[0] == 404


def test_accepted_risks_and_regulations_reach_the_report(app, gate):
    gate.set()
    accepted = """[[accepted]]
domain = "weak.example"
issue = "No security.txt"
reason = "Handled by <b>phone</b>"
owner = "IT"
expires = 2999-01-01"""
    form = [("domains", "weak.example"), ("norms", "ar"), ("norms", "xx"), ("accepted", accepted), *ALL]
    path = app("POST", "/scans", form)[1]["location"]
    page = app.finished(path)
    assert "Handled by &lt;b&gt;phone" in page and "is-low accepted" in page
    assert "DA 641/2021" in page and "Directriz 6" in page
    assert "DA 641/2021" in app("GET", f"{path}/report.csv")[2]
    status, _, body = app("POST", "/scans", [("domains", "weak.example"), ("accepted", "[[accepted]]"), *ALL])
    assert status == 422 and "Accepted risk 1 needs: domain, issue, reason, owner, expires." in body


def test_a_scan_can_be_repeated_and_compared(app, gate):
    path = app.scan("weak.example\ngood.example", org="ACME")
    assert app("POST", f"{path}/again", [])[0] == 404  # nothing to compare with yet
    gate.set()
    assert "What changed since" not in app.finished(path)
    status, headers, _ = app("POST", f"{path}/again", [])
    assert status == 303 and headers["location"] != path
    page = app.finished(headers["location"])
    assert "What changed since" in page and "Nothing changed since" in page and "ACME" in page
    assert app("POST", f"{path}/again", [], {"Origin": "https://evil.example"})[0] == 403
    assert app("POST", "/scans/missing/again", [])[0] == 404


def test_repeating_a_scan_respects_the_limit(app, gate):
    gate.set()
    path = app.scan("good.example")
    app.finished(path)
    gate.clear()
    for _ in range(MAX_ACTIVE):
        app.scan("good.example")
    status, _, body = app("POST", f"{path}/again", [])
    assert status == 429 and "already running 3 scans" in body


def test_a_saved_report_can_be_the_earlier_scan(app, gate):
    gate.set()
    path = app.scan("weak.example\ngood.example")
    app.finished(path)
    saved = app("GET", f"{path}/report.json")[2]
    form = [("domains", "weak.example\nnew.example"), ("before", saved), *ALL]
    page = app.finished(app("POST", "/scans", form)[1]["location"])
    assert "What changed since" in page and "Not scanned this time: good.example." in page
    status, _, body = app("POST", "/scans", [("domains", "weak.example"), ("before", "{<b>"), *ALL])
    assert status == 422 and "This is not a JSON file." in body and "{&lt;b&gt;" in body
