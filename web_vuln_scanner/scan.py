"""Crawl one origin and run the checks on what it finds."""

import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

from . import checks, netguard
from .checks import CONFIRMED, POSSIBLE, Finding
from .client import BadURL, Client, OutOfTime, RequestFailed, parse
from .page import Page, risky

MAX_PAGES = 50
MAX_SECONDS = 300.0
DELAY = 0.5
MAX_QUEUE = 2000
MAX_PARAMS = 40
MAX_FORMS = 50
# Never put a test value here: these carry credentials or tokens.
_SECRET = ("password", "passwd", "pwd", "csrf", "token", "secret")


class PageLimit(Exception):
    pass


@dataclass
class Report:
    target: str
    pages: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    parameters: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)       # left alone on purpose
    incomplete: list = field(default_factory=list)    # why the scan is not whole
    requests: int = 0

    def as_dict(self):
        return {"target": self.target, "complete": not self.incomplete,
                "incomplete": self.incomplete, "findings": [f.as_dict() for f in self.findings],
                "pages": self.pages, "forms": self.forms, "parameters": self.parameters,
                "skipped": self.skipped, "requests": self.requests}


def _add(items, value):
    if value not in items:
        items.append(value)


class Scanner:
    def __init__(self, url, max_pages=MAX_PAGES, max_seconds=MAX_SECONDS, delay=DELAY,
                 post_forms=False, lookup=netguard.lookup):
        self.origin, self.start = parse(url)
        self.client = Client(self.origin, time.monotonic() + max_seconds, delay, lookup)
        self.max_pages, self.max_seconds, self.post_forms = max_pages, max_seconds, post_forms
        self.report = Report(self.origin.url(self.start))
        self.queue = deque([self.start])
        self.seen = {self._key(self.start)}
        self.tested = set()
        self.headers = {}                             # missing set -> urls

    def run(self):
        try:
            first = True
            while self.queue:
                if len(self.report.pages) >= self.max_pages:
                    raise PageLimit
                self._visit(self.queue.popleft(), first)
                first = False
        except PageLimit:
            self._incomplete(f"page limit of {self.max_pages} reached (--max-pages)")
        except OutOfTime:
            self._incomplete(f"time limit of {self.max_seconds:g}s reached (--max-seconds)")
        except netguard.Blocked as error:
            self._incomplete(str(error))
        for missing, urls in self.headers.items():
            more = f" (and {len(urls) - 1} more pages)" if len(urls) > 1 else ""
            self.report.findings.append(Finding(
                "missing-headers", CONFIRMED, urls[0], "GET", None,
                f"the response has no {', '.join(missing)}{more}"))
        self.report.findings.sort(key=lambda f: (f.confidence != CONFIRMED, f.check, f.url))
        self.report.requests = self.client.count
        return self.report

    def _incomplete(self, why):
        _add(self.report.incomplete, why)

    # --- crawling ------------------------------------------------------------

    @staticmethod
    def _key(target):
        """Pages that differ only in parameter values count once."""
        parts = urlsplit(target)
        return parts.path, tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))

    def _resolve(self, base, link):
        """The path on this origin that link points to, or None."""
        try:
            absolute = urljoin(base, link.strip().split("#")[0])
            origin, target = parse(absolute)
        except (BadURL, ValueError):
            return None
        return target if origin == self.origin else None

    def _enqueue(self, target, text=""):
        word = risky(target, text)
        if word:
            _add(self.report.skipped, f"link {target}: looks like it changes something ({word})")
            return
        key = self._key(target)
        if key in self.seen:
            return
        if len(self.seen) >= MAX_QUEUE:
            self._incomplete(f"more than {MAX_QUEUE} links found, the rest were dropped")
            return
        self.seen.add(key)
        self.queue.append(target)

    def _visit(self, target, first):
        url = self.origin.url(target)
        try:
            response = self.client.request("GET", target)
        except RequestFailed as error:
            self._incomplete(f"{url}: {error}")
            return
        self.report.pages.append(url)
        if first and response.status >= 400:
            self._incomplete(f"the start page answered {response.status}")
        if response.truncated and response.is_html:
            self._incomplete(f"{url}: only the first part of a very large page was read")

        location = response.headers.get("Location")
        if 300 <= response.status < 400 and location:
            goes = self._resolve(url, location)
            if goes is not None:
                self._enqueue(goes)
            elif first:
                self._incomplete(f"the start page redirects to {location}, off the given host and "
                                 "port: refused, nothing was sent there")
            else:
                _add(self.report.skipped, f"redirect to {location}: off the given host and port")

        if 200 <= response.status < 300 and response.is_html:
            missing = tuple(checks.missing_headers(response, self.origin.scheme == "https"))
            if missing:
                self.headers.setdefault(missing, []).append(url)
        listing = checks.check_listing(response)
        if listing:
            self.report.findings.append(Finding("directory-listing", listing[0], url, "GET", None, listing[1]))
        found = checks.sql_error(response.body)
        if found and not urlsplit(target).query:
            self.report.findings.append(Finding(
                "sql-error", POSSIBLE, url, "GET", None,
                f"a {found[0]} error shows without any test value: {found[1]}"))

        page = Page(response.body) if response.is_html else None
        if page:
            try:
                base = urljoin(url, page.base) if page.base else url
            except ValueError:
                base = url
            for link, text in page.links:
                goes = self._resolve(base, link) if link else None
                if goes is not None:
                    self._enqueue(goes, text)
                    self._parents(goes)

        self._parents(target)
        parts = urlsplit(target)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if params and not risky(target):
            self._test("GET", parts.path, params, [name for name, _ in params])
        if page:
            for form in page.forms[:MAX_FORMS]:
                self._form(url, base, form)

    def _parents(self, target):
        """Ask for the folders above a page: that is where listings show.

        Never above the folder the scan started in.
        """
        top = urlsplit(self.start).path.rsplit("/", 1)[0] + "/"
        path = urlsplit(target).path
        while path.count("/") > 1:
            path = path.rstrip("/").rsplit("/", 1)[0] + "/"
            if path.startswith(top):
                self._enqueue(path)

    # --- forms and parameters ------------------------------------------------

    def _form(self, page_url, base, form):
        action = self._resolve(base, form.action or page_url)
        method = "POST" if form.method == "post" else "GET"
        shown = action if action is not None else form.action
        why = None
        if action is None:
            why = "it sends to another host or port"
        elif form.method not in ("get", "post"):
            why = f"method {form.method!r} is not sent"
        elif form.login:
            why = "it has a password field, and this tool never logs in"
        elif form.elsewhere:
            why = "a button in it sends somewhere else"
        elif form.upload:
            why = "it uploads files"
        elif risky(action, *form.words):
            why = f"looks like it changes something ({risky(action, *form.words)})"
        elif method == "POST" and not self.post_forms:
            why = "POST can change things; send it with --post-forms"
        entry = {"page": page_url, "action": shown, "method": method,
                 "parameters": sorted(form.fields), "sent": why is None}
        if any(all(entry[k] == f[k] for k in ("action", "method", "parameters")) for f in self.report.forms):
            return
        self.report.forms.append(entry)
        if why:
            _add(self.report.skipped, f"form {method} {shown}: {why}")
            return
        path = urlsplit(action).path
        pairs = list(form.fields.items())
        if method == "GET":
            # A browser replaces the action's query with the form's fields.
            self._test("GET", path, pairs, form.testable)
        else:
            self._test("POST", action, pairs, form.testable)

    def _send(self, method, path, pairs):
        encoded = urlencode(pairs)
        if method == "GET":
            target = f"{path}?{encoded}" if encoded else path
            return target, self.client.request("GET", target)
        return path, self.client.request("POST", path, encoded)

    def _test(self, method, path, pairs, names):
        url = self.origin.url(path)
        names = [n for n in dict.fromkeys(names) if not any(s in n.lower() for s in _SECRET)]
        if len(names) > MAX_PARAMS:
            self._incomplete(f"{url}: only the first {MAX_PARAMS} parameters were tested")
        for name in names[:MAX_PARAMS]:
            key = (method, path, name, tuple(sorted({k for k, _ in pairs})))
            if key in self.tested:
                continue
            self.tested.add(key)
            _add(self.report.parameters, {"url": url, "method": method, "name": name})
            try:
                self._probe(method, path, pairs, name)
            except RequestFailed as error:
                self._incomplete(f"{method} {url} parameter {name}: {error}")

    def _probe(self, method, path, pairs, name):
        url = self.origin.url(path)
        original = next((v for k, v in pairs if k == name), "")

        def send(value):
            changed = [(k, value if k == name else v) for k, v in pairs]
            target, response = self._send(method, path, changed)
            sent = f"{method} {target}" if method == "GET" else f"{method} {target} with {urlencode(changed)}"
            return response, sent

        def found(check, confidence, sent, proof):
            same = (check, url, method, name)
            if any((f.check, f.url, f.method, f.parameter) == same for f in self.report.findings):
                return
            self.report.findings.append(Finding(check, confidence, url, method, name, f"{sent} -> {proof}"))

        value, token = checks.xss_probe()
        response, sent = send(value)
        hit = checks.check_xss(response, token)
        if hit:
            found("reflected-xss", hit[0], sent, hit[1])

        response, sent = send(original + "'")
        error = checks.sql_error(response.body)
        if error:
            # A real break goes away when the value is sent as it was, or with the quote doubled.
            clean = not checks.sql_error(send(original)[0].body)
            balanced = not checks.sql_error(send(original + "''")[0].body)
            found("sql-error", CONFIRMED if clean and balanced else POSSIBLE, sent,
                  f"{response.status}, {error[0]} error: {error[1]}")

        for probe in checks.REDIRECT_PROBES:
            response, sent = send(probe)
            hit = checks.check_redirect(response, url)
            if hit:
                found("open-redirect", hit[0], sent, hit[1])
                break
