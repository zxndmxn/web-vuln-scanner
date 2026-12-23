"""A page written to stall or break the scanner."""

import time
import unittest
from email.message import Message

from web_vuln_scanner import checks, page
from web_vuln_scanner.client import Response

from .practice_site import Site, page as html
from .support import scan

SIZE = 1 << 20


class Hostile(unittest.TestCase):
    def test_nothing_stalls(self):
        headers = Message()
        headers["Content-Type"] = "text/html"
        for piece in ("<meta http-equiv=refresh ", "<meta ", "<title>index of /", "warning: ",
                      "<!--", "<a ", "<a href=x><b>t</b>"):
            response = Response(200, headers, (piece * (SIZE // len(piece) + 1))[:SIZE])
            start = time.monotonic()
            checks.check_redirect(response, "http://a/")
            checks.check_listing(response)
            checks.sql_error(response.body)
            checks.check_xss(response, "token")
            page.Page(response.body)
            self.assertLess(time.monotonic() - start, 8, piece)

    def test_a_refresh_tag_redirect(self):
        headers = Message()
        response = Response(200, headers, '<meta http-equiv="refresh" content="0;url=//wvs-probe.invalid/">')
        self.assertEqual(checks.check_redirect(response, "http://a/")[0], "confirmed")

    def test_bad_base_and_non_ascii_links(self):
        body = html("b", '<base href="http://[bad"><a href="/caf\u00e9?q=\u2603">x</a>')
        with Site({"/b": (body,)}) as site:
            _, data = scan(site.url + "/b")
        self.assertEqual(data["incomplete"], [])
