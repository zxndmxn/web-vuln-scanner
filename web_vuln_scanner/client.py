"""HTTP to one host and port, and nowhere else.

A request names a path, never a host, so nothing found on a page can send it
elsewhere. No cookies, no credentials, no proxy, and redirects are not followed
here.
"""

import http.client
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from . import __version__, netguard

TIMEOUT = 10.0
MAX_BYTES = 1024 * 1024
MAX_URL = 2000
DEFAULT_PORTS = {"http": 80, "https": 443}


class BadURL(Exception):
    pass


class RequestFailed(Exception):
    pass


class OutOfTime(BaseException):
    """Not an Exception, so no "except Exception" on the way can swallow it."""


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int

    @property
    def netloc(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    def url(self, target):
        return f"{self.scheme}://{self.netloc}{target}"


def parse(url):
    """Split a full http(s) URL into (Origin, request target)."""
    if len(url) > MAX_URL:
        raise BadURL(f"the URL is longer than {MAX_URL} characters")
    if not url or any(c.isspace() or not c.isprintable() for c in url) or "\\" in url:
        raise BadURL("the URL has spaces, backslashes or control characters")
    try:
        parts = urlsplit(url)
        port = parts.port
        host = (parts.hostname or "").encode("idna").decode("ascii").rstrip(".")
    except (ValueError, UnicodeError):
        raise BadURL("the URL could not be read") from None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise BadURL("the URL must start with http:// or https://")
    if parts.username is not None or parts.password is not None:
        raise BadURL("the URL must not carry a user name or password")
    if not host or port == 0:
        raise BadURL("the URL has no usable host or port")
    target = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parts.query:
        target += "?" + quote(parts.query, safe="/%:@!$&'()*+,;=-._~?")
    return Origin(scheme, host.lower(), port or DEFAULT_PORTS[scheme]), target


@dataclass
class Response:
    status: int
    headers: object
    body: str
    truncated: bool = False

    @property
    def is_html(self):
        if not self.headers.get("Content-Type"):
            return True                                 # a browser would guess
        return self.headers.get_content_type() in ("text/html", "application/xhtml+xml")


class Client:
    def __init__(self, origin, deadline, delay=0.5, lookup=netguard.lookup, timeout=TIMEOUT):
        self.origin, self.deadline, self.delay = origin, deadline, delay
        self.lookup, self.timeout = lookup, timeout
        self.address = None                             # pinned by the first connection
        self.count = 0
        self._last = None

    def _left(self, until):
        left = until - time.monotonic()
        if left <= 0:
            if until >= self.deadline:
                raise OutOfTime
            raise TimeoutError
        return left

    def _pause(self):
        if self._last is not None:
            wait = self._last + self.delay - time.monotonic()
            if wait > 0:
                if time.monotonic() + wait >= self.deadline:
                    raise OutOfTime
                time.sleep(wait)

    def _connect(self, until):
        """Look the name up again for every request and check what answers."""
        origin = self.origin
        found = netguard.resolve(origin.host, origin.port, self._left(until), self.lookup)
        if self.address is not None:
            if self.address not in found:
                raise netguard.Blocked(f"{origin.host} moved from {self.address} to {found[0]} during the scan")
            found = [self.address]
        for i, address in enumerate(found):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.settimeout(self._left(until))
                sock.connect((address, origin.port))
                netguard.require_lab(sock.getpeername()[0])   # the address really connected to
            except OSError:
                sock.close()
                if i == len(found) - 1:
                    raise
                continue
            except BaseException:
                sock.close()
                raise
            self.address = address
            return sock

    def request(self, method, target, body=None):
        if not target.startswith("/"):
            raise RequestFailed("not a path")
        self._pause()
        self._left(self.deadline)
        until = min(self.deadline, time.monotonic() + self.timeout)
        try:
            return self._send(method, target, body, until)
        except (OSError, ValueError, http.client.HTTPException) as error:
            if time.monotonic() >= self.deadline:
                raise OutOfTime from None
            if time.monotonic() >= until or isinstance(error, TimeoutError):
                raise RequestFailed(f"timed out after {self.timeout:g}s") from None
            if isinstance(error, ssl.SSLCertVerificationError):
                raise RequestFailed("the certificate did not verify, so nothing was sent") from None
            raise RequestFailed(f"{type(error).__name__}: {error}") from None
        finally:
            self._last = time.monotonic()

    def _send(self, method, target, body, until):
        sock = self._connect(until)
        # Socket timeouts restart on every byte; this cuts off a slow drip.
        raw = sock.dup()
        watchdog = threading.Timer(self._left(until), _shutdown, (raw,))
        watchdog.daemon = True
        watchdog.start()
        try:
            if self.origin.scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.origin.host)
            conn = http.client.HTTPConnection(self.origin.host, self.origin.port)
            conn.sock = sock
            headers = {"Host": self.origin.netloc, "User-Agent": f"web-vuln-scanner/{__version__}",
                       "Accept": "text/html,*/*;q=0.5", "Accept-Encoding": "identity",
                       "Connection": "close"}
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            self.count += 1
            conn.request(method, target, body=body, headers=headers)
            response = conn.getresponse()
            data = bytearray()
            while len(data) <= MAX_BYTES:
                chunk = response.read1(65536)
                self._left(until)
                if not chunk:
                    if response.length:
                        raise OSError("the connection closed early")
                    break
                data += chunk
            self._left(until)
            try:
                text = data[:MAX_BYTES].decode(response.headers.get_content_charset() or "utf-8", "replace")
            except (LookupError, ValueError):
                text = data[:MAX_BYTES].decode("utf-8", "replace")
            return Response(response.status, response.headers, text, len(data) > MAX_BYTES)
        finally:
            watchdog.cancel()
            sock.close()
            raw.close()


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
