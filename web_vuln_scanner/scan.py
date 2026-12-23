"""Crawl one origin and run the checks on what it finds."""

import signal
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

from . import checks, netguard
from .checks import CONFIRMED, POSSIBLE, Finding
from .client import MAX_URL, BadURL, Client, OutOfTime, RequestFailed, parse
from .page import Page, risky

MAX_PAGES = 50
MAX_SECONDS = 300.0
DELAY = 0.5
MAX_QUEUE = 2000
MAX_PARAMS = 40
MAX_FORMS = 200                                       # per scan
MAX_DEPTH = 20
# The server would not take the request, so nothing was tested by it.
_REFUSED = (413, 414, 429, 431)
MAX_LEFT = 50                                         # lines listed under "Left alone"
MAX_REASONS = 20                                      # lines listed under "SCAN INCOMPLETE"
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


@contextmanager
def alarm(seconds):
    """Raise OutOfTime in whatever is running: parsing and regexes too, not only requests.

    Needs Unix timers and the main thread. Without them only requests are timed.
    """
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        yield
        return

    def ring(*_):
        raise OutOfTime

    before = signal.signal(signal.SIGALRM, ring)
    try:
        # Repeats, in case one is raised somewhere that drops exceptions.
        signal.setitimer(signal.ITIMER_REAL, max(seconds, 0.01), 0.5)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def _listed(items, limit):
    """The first few of an ordered set, and a count of the rest."""
    shown = list(items)[:limit]
    if len(items) > limit:
        shown.append(f"... and {len(items) - limit} more, not listed")
    return shown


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
        # Dicts used as ordered sets: adding stays quick however many there are.
        self.skipped, self.incomplete = {}, {}
        self.form_keys, self.found, self.elsewhere = set(), set(), set()
        self.listings = {}                            # path -> finding: sorted views are one folder
        self.rows = set()                             # parameters already listed

    def run(self):
        try:
            with alarm(self.client.deadline - time.monotonic()):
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
        self.report.findings += self.listings.values()
        for missing, urls in self.headers.items():
            more = f" (and {len(urls) - 1} more pages)" if len(urls) > 1 else ""
            self.report.findings.append(Finding(
                "missing-headers", CONFIRMED, urls[0], "GET", None,
                f"the response has no {', '.join(missing)}{more}"))
        self.report.findings.sort(key=lambda f: (f.confidence != CONFIRMED, f.check, f.url))
        if len(self.skipped) > MAX_LEFT:
            self._incomplete(f"more than {MAX_LEFT} things were left alone, the rest are only counted")
        self.report.skipped = _listed(self.skipped, MAX_LEFT)
        if self.elsewhere:
            self.report.skipped.append(f"{len(self.elsewhere)} links to other hosts or ports: not followed")
        self.report.incomplete = _listed(self.incomplete, MAX_REASONS)
        self.report.requests = self.client.count
        return self.report

    def _incomplete(self, why):
        self.incomplete[why] = None

    def _skip(self, why):
        self.skipped[why] = None

    def _too_long(self, link):
        if len(link) <= MAX_URL:
            return False
        self._incomplete(f"a link longer than {MAX_URL} characters was not followed")
        return True

    # --- crawling ------------------------------------------------------------

    @staticmethod
    def _key(target):
        """Pages that differ only in parameter values count once."""
        parts = urlsplit(target)
        return parts.path, tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))

    def _resolve(self, base, link):
        """The path on this origin that link points to, or None."""
        # As a browser does: drop tabs and line breaks, encode spaces, read \ as /.
        link = link.strip().split("#")[0]
        if self._too_long(link):
            return None
        link = link.translate({9: None, 10: None, 13: None, 32: "%20", 92: "/"})
        try:
            absolute = urljoin(base, link)
            if urlsplit(absolute).scheme.lower() not in ("http", "https"):
                return None                           # mailto:, javascript: and the like
            if self._too_long(absolute):
                return None
            origin, target = parse(absolute)
        except (BadURL, ValueError):
            self._skip(f"link {link[:100]}: could not be read")
            return None
        if origin != self.origin:
            self.elsewhere.add(absolute)
            return None
        return None if self._too_long(target) else target

    def _enqueue(self, target, text=""):
        word = risky(target, text)
        if word:
            self._skip(f"link {target}: looks like it changes something ({word})")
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
        self._check_whole(url, response)

        location = response.headers.get("Location")
        if 300 <= response.status < 400 and location:
            goes = self._resolve(url, location)
            if goes is not None:
                self._enqueue(goes)
            elif first:
                self._incomplete(f"the start page redirects to {location}, off the given host and "
                                 "port: refused, nothing was sent there")
            else:
                self._skip(f"redirect to {location[:200]}: not followed")

        if 200 <= response.status < 300 and response.is_html:
            missing = tuple(checks.missing_headers(response, self.origin.scheme == "https"))
            if missing:
                self.headers.setdefault(missing, []).append(url)
        listing = checks.check_listing(response)
        if listing:
            path = urlsplit(target).path
            held = self.listings.get(path)
            # Keep the surest view of a folder.
            if held is None or (listing[0] == CONFIRMED and held.confidence == POSSIBLE):
                self.listings[path] = Finding("directory-listing", listing[0], url, "GET", None, listing[1])
        found = checks.sql_error(response.body)
        if found and not urlsplit(target).query:
            self.report.findings.append(Finding(
                "sql-error", POSSIBLE, url, "GET", None,
                f"a {found[0]} error shows without any test value: {found[1]}"))

        page = Page(response.body) if response.is_html else None
        if page:
            for why in page.cut:
                self._incomplete(f"{url}: {why}")
            if page.broken:
                self._incomplete(f"{url}: the HTML could not be read to the end")
            try:
                base = urljoin(url, page.base) if page.base else url
            except ValueError:
                base = url
            for link, text in page.links:
                goes = self._resolve(base, link) if link else None
                if goes is not None:
                    self._enqueue(goes, " ".join(text))
                    self._parents(goes)

        self._parents(target)
        parts = urlsplit(target)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if params and not risky(target):
            self._test("GET", parts.path, params, [name for name, _ in params])
        if page:
            for form in page.forms:
                self._form(url, base, form)

    def _parents(self, target):
        """Ask for the folders above a page: that is where listings show.

        Never above the folder the scan started in.
        """
        top = urlsplit(self.start).path.rsplit("/", 1)[0] + "/"
        path = urlsplit(target).path
        folders = path.rstrip("/").split("/")[1:-1]
        if len(folders) > MAX_DEPTH:
            self._incomplete(f"folders more than {MAX_DEPTH} deep were not asked for")
        if path.count("/") < 2:
            return
        above = "/"
        for folder in [None, *folders[:MAX_DEPTH]]:
            above += "" if folder is None else folder + "/"
            if above != path and above.startswith(top):
                self._enqueue(above)

    # --- forms and parameters ------------------------------------------------

    def _form(self, page_url, base, form):
        action = self._resolve(base, form.action or page_url)
        method = "POST" if form.method == "post" else "GET"
        shown = action if action is not None else form.action
        why = None
        if form.cut:
            why = "it is too big to read whole"
        elif action is None:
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
        key = (shown, method, tuple(entry["parameters"]))
        if key in self.form_keys:
            return
        if len(self.form_keys) >= MAX_FORMS:
            self._incomplete(f"more than {MAX_FORMS} forms found, the rest were not sent")
            return
        self.form_keys.add(key)
        entry["action"] = shown[:MAX_URL]
        self.report.forms.append(entry)
        if why:
            self._skip(f"form {method} {shown[:200]}: {why}")
            return
        path = urlsplit(action).path
        pairs = list(form.fields.items())
        if method == "GET":
            # A browser replaces the action's query with the form's fields.
            self._test("GET", path, pairs, form.testable)
        else:
            self._test("POST", action, pairs, form.testable)

    def _check_whole(self, url, response):
        if response.status in _REFUSED:
            self._incomplete(f"{url}: the server answered {response.status} and did not take the request")
        if response.truncated:
            self._incomplete(f"{url}: only the first part of a very large response was read")

    def _send(self, method, path, pairs):
        encoded = urlencode(pairs)
        if method == "GET":
            target = f"{path}?{encoded}" if encoded else path
            return target, self.client.request("GET", target)
        return path, self.client.request("POST", path, encoded)

    def _test(self, method, path, pairs, names):
        url = self.origin.url(path)
        wanted = []
        for name in dict.fromkeys(names):
            if any(s in name.lower() for s in _SECRET):
                self._skip(f"parameter {name} of {url}: looks like a password or token")
            else:
                wanted.append(name)
        names = wanted
        if len(names) > MAX_PARAMS:
            self._incomplete(f"{url}: only the first {MAX_PARAMS} parameters were tested")
        shape = tuple(sorted({k for k, _ in pairs}))
        for name in names[:MAX_PARAMS]:
            key = (method, path, name, shape)
            if key in self.tested:
                continue
            self.tested.add(key)
            if (method, url, name) not in self.rows:
                self.rows.add((method, url, name))
                self.report.parameters.append({"url": url, "method": method, "name": name})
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
            self._check_whole(url, response)
            sent = f"{method} {target}" if method == "GET" else f"{method} {target} with {urlencode(changed)}"
            return response, sent

        def found(check, confidence, sent, proof):
            same = (check, url, method, name)
            if same in self.found:
                return
            self.found.add(same)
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
