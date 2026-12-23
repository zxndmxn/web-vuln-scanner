"""The five checks. Test values are inert: no script, no query, no real host."""

import re
import secrets
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

CONFIRMED, POSSIBLE = "confirmed", "possible"
PROBE_HOST = "wvs-probe.invalid"                    # .invalid never resolves

FIXES = {
    "reflected-xss": "Escape the value for the place it lands in before putting it in the page (your "
                     "template engine's auto-escaping does this), and quote every attribute.",
    "sql-error": "Pass values to the database as parameters, never by joining strings into the query. "
                 "Show visitors a plain error page and keep database messages in the server log.",
    "open-redirect": "Only redirect to a fixed list of places, or to paths that start with a single / "
                     "and have no backslash. Do not send people to a URL taken from the request.",
    "missing-headers": "Set these headers once in the web server or app so every response has them.",
    "directory-listing": "Turn directory listing off (Apache: Options -Indexes, nginx: autoindex off) "
                         "and remove files that should not be public.",
}


@dataclass
class Finding:
    check: str
    confidence: str
    url: str
    method: str
    parameter: str | None
    proof: str

    @property
    def fix(self):
        return FIXES[self.check]

    def as_dict(self):
        return {"check": self.check, "confidence": self.confidence, "url": self.url,
                "method": self.method, "parameter": self.parameter, "proof": self.proof,
                "fix": self.fix}


def excerpt(body, start, length=0, around=40):
    text = body[max(start - around, 0):start + max(length, 1) + around]
    return " ".join(text.split())


# --- reflected XSS -----------------------------------------------------------

def xss_probe(token=None):
    """Returns (value, token). It tries to add an attribute and an empty tag."""
    token = token or secrets.token_hex(4)
    return f"x\"' wvsa{token}=1 ><wvst{token}>", token


class _Landing(HTMLParser):
    """Where did the probe end up, as a parser sees it?"""

    INERT = ("textarea", "title", "noscript", "template", "xmp")

    def __init__(self, token):
        super().__init__()
        self.tag, self.attr = f"wvst{token}", f"wvsa{token}"
        self.token = token
        self.inside = []
        self.element = self.attribute = self.inert = self.script = False

    def handle_starttag(self, tag, attrs):
        hit = tag.startswith(self.tag), any(name == self.attr for name, _ in attrs)
        if any(hit) and self.inside:
            self.inert = True
        else:
            self.element |= hit[0]
            self.attribute |= hit[1]
        if tag in self.INERT or tag == "script":
            self.inside.append(tag)

    def handle_endtag(self, tag):
        if tag in self.inside:
            self.inside.remove(tag)

    def handle_data(self, data):
        # Quotes that arrive unescaped inside a script can end a string there.
        if self.lasttag == "script" and self.token in data and "x\"' " in data.replace("\\\\", ""):
            self.script = True

    def handle_comment(self, data):
        if self.tag in data:
            self.inert = True


def check_xss(response, token):
    """(confidence, proof) or None."""
    if not response.is_html or token not in response.body:
        return None
    seen = _Landing(token)
    try:
        seen.feed(response.body)
        seen.close()
    except Exception:
        pass
    body = response.body
    for mark in (f"wvsa{token}", f"<wvst{token}"):
        at = body.find(mark)
        if at >= 0:
            break
    else:
        at = body.find(token)
    proof = excerpt(body, at, len(token) + 5)
    if seen.element:
        return CONFIRMED, f"the test tag came back as a real element: {proof}"
    if seen.attribute:
        return CONFIRMED, f"the test attribute came back as a real attribute: {proof}"
    if seen.script:
        return POSSIBLE, f"quotes came back unescaped inside a script: {proof}"
    if seen.inert or f"<wvst{token}>" in body:
        return POSSIBLE, f"markup came back unescaped where it does not run as it is: {proof}"
    return None


# --- SQL error messages ------------------------------------------------------

_SQL = tuple((name, re.compile(pattern, re.I)) for name, pattern in (
    ("MySQL/MariaDB", r"you have an error in your sql syntax|warning:\s*mysqli?_\w+\(|mysqli?_sql_exception"),
    ("PostgreSQL", r"psqlexception|pg_query\(\):|unterminated quoted (string|identifier) at or near|"
                   r"error:\s+syntax error at or near|psycopg2?\.\w*errors?"),
    ("SQLite", r"sqlite3?\.(operationalerror|programmingerror)|sqlite_error|sqliteexception|"
               r"unrecognized token: \"|sqlstate\[\w+\]"),
    ("SQL Server", r"unclosed quotation mark after the character string|microsoft ole db provider for sql|"
                   r"system\.data\.sqlclient\.sqlexception"),
    ("Oracle", r"\bora-\d{5}\b|quoted string not properly terminated"),
))


def sql_error(body):
    """(database, proof) or None."""
    for name, pattern in _SQL:
        found = pattern.search(body)
        if found:
            return name, excerpt(body, found.start(), len(found.group()))
    return None


# --- open redirect -----------------------------------------------------------

REDIRECT_PROBES = (f"https://{PROBE_HOST}/", f"//{PROBE_HOST}/")
# One bounded tag at a time: an open-ended pattern stalls on a hostile page.
_META = re.compile(r"<meta\b[^<>]{0,500}>", re.I)
_IS_REFRESH = re.compile(r"http-equiv\s*=\s*[\"']?refresh", re.I)
_REFRESH_URL = re.compile(r"url\s*=\s*[\"']?([^\"'>\s]+)", re.I)


def _leaves(location, url):
    try:
        return urlsplit(urljoin(url, location.strip().replace("\\", "/"))).hostname == PROBE_HOST
    except ValueError:
        return False


def check_redirect(response, url):
    """(confidence, proof) or None. The redirect is read, never followed."""
    location = response.headers.get("Location", "")
    if 300 <= response.status < 400 and location and _leaves(location, url):
        return CONFIRMED, f"{response.status} with Location: {location}"
    refresh = response.headers.get("Refresh", "")
    if "=" in refresh and _leaves(refresh.split("=", 1)[1].strip("\"' "), url):
        return CONFIRMED, f"Refresh: {refresh}"
    for tag in _META.finditer(response.body) if response.is_html else ():
        goes = _IS_REFRESH.search(tag.group()) and _REFRESH_URL.search(tag.group())
        if goes and _leaves(goes.group(1), url):
            return CONFIRMED, f"page refresh tag: {tag.group()}"
    return None


# --- security headers --------------------------------------------------------

def missing_headers(response, https):
    """Names of the headers an HTML page should have and does not."""
    headers = response.headers
    policies = ",".join(headers.get_all("Content-Security-Policy") or [])
    missing = []
    if not policies.strip():
        missing.append("Content-Security-Policy")
    if headers.get("X-Content-Type-Options", "").split(",")[0].strip().lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    frame = headers.get("X-Frame-Options", "").strip().lower()
    if "frame-ancestors" not in policies.lower() and frame not in ("deny", "sameorigin"):
        missing.append("X-Frame-Options or CSP frame-ancestors")
    if not headers.get("Referrer-Policy", "").strip():
        missing.append("Referrer-Policy")
    if https and not re.search(r"max-age\s*=\s*\"?[1-9]", headers.get("Strict-Transport-Security", ""), re.I):
        missing.append("Strict-Transport-Security")
    return missing


# --- directory listing -------------------------------------------------------

_TITLE = re.compile(r"<title>\s*((?:index of|directory listing for)\s+/[^<]*)</title>", re.I)
_HEADING = re.compile(r"<h1>\s*(?:index of|directory listing for)\s+/", re.I)
_ENTRIES = re.compile(r"parent directory|<a href=\"\.\./\"|<hr>\s*<ul>|\?C=N;O=D", re.I)


def check_listing(response):
    """(confidence, proof) or None."""
    if response.status != 200 or not response.is_html:
        return None
    title = _TITLE.search(response.body)
    if not title:
        return None
    proof = f"page title: {' '.join(title.group(1).split())}"
    if _HEADING.search(response.body) and _ENTRIES.search(response.body):
        return CONFIRMED, proof + ", with the server's file list"
    return POSSIBLE, proof
