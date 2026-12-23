"""Pages built to outlast the time limit, and caps that must never be silent."""

import time
import unittest
from unittest import mock

from web_vuln_scanner import scan as scanning
from web_vuln_scanner.page import Page

from .practice_site import Site, page
from .support import run, scan


def timed(body, *argv):
    """(seconds, exit code, report) for one hostile start page."""
    with Site({"/": (page("x", body),)}) as site:
        start = time.monotonic()
        code, data = scan(site.url + "/", "--max-seconds", "5", *argv)
        return time.monotonic() - start, code, data, list(site.hits)


class Stalls(unittest.TestCase):
    def check(self, body, reason):
        seconds, code, data, hits = timed(body)
        self.assertLess(seconds, 7)
        self.assertEqual((code, data["complete"]), (2, False))
        self.assertIn(reason, " | ".join(data["incomplete"]))
        return data, hits

    def test_a_link_with_400000_folders(self):
        self.check(f'<a href="{"a/" * 400000}">deep</a>', "longer than 2000")

    def test_a_deep_link_inside_the_length_limit(self):
        _, hits = self.check(f'<a href="/{"a/" * 900}">deep</a>', "more than 20 deep")
        self.assertLess(len(hits), 60)

    def test_a_form_with_55000_fields(self):
        body = "<form action=/s>" + "".join(f"<input name=f{i}>" for i in range(55000)) + "</form>"
        data, hits = self.check(body, "too big to read whole")
        self.assertEqual([h for h in hits if "/s" in h], [])
        self.assertFalse(data["forms"][0]["sent"])

    def test_55000_delete_links(self):
        body = "".join(f"<a href=/del/{i}>x</a>" for i in range(55000))
        data, hits = self.check(body, "first 2000 links")
        self.assertEqual(hits, ["GET /"])
        self.assertEqual(len(data["skipped"]), 51)
        self.assertIn("1951 more", data["skipped"][-1])
        with Site({"/": (page("x", body),)}) as site:
            _, out, _ = run(site.url + "/", "--delay", "0")
        self.assertLess(len(out), 20000)

    def test_the_time_limit_cuts_off_parsing(self):
        def forever(self, html):
            while True:
                try:
                    sum(range(1000))
                except Exception:
                    pass

        with mock.patch.object(Page, "feed", forever):
            seconds, code, data, _ = timed("")
        self.assertLess(seconds, 7)
        self.assertEqual(code, 2)
        self.assertIn("time limit", data["incomplete"][-1])


class NothingSilent(unittest.TestCase):
    def incomplete(self, body, reason):
        _, code, data, hits = timed(body)
        self.assertEqual(code, 2, data)
        self.assertIn(reason, " | ".join(data["incomplete"]))
        return data, hits

    def test_the_51st_form(self):
        body = "".join(f"<form action=/f{i}><input name=q></form>" for i in range(51))
        data, _ = self.incomplete(body, "first 50 forms")
        self.assertEqual(len(data["forms"]), 50)

    def test_a_delete_field_past_the_field_cap(self):
        fields = "".join(f"<input name=f{i}>" for i in range(201))
        _, hits = self.incomplete(f"<form action=/s>{fields}<input type=hidden name=a value=delete></form>",
                                  "not sent")
        self.assertEqual(hits, ["GET /"])

    def test_the_scan_wide_form_cap(self):
        with mock.patch.object(scanning, "MAX_FORMS", 1):
            self.incomplete("<form action=/a><input name=q></form><form action=/b><input name=q></form>",
                            "more than 1 forms")

    def test_parameter_and_queue_caps(self):
        query = "&".join(f"p{i}=1" for i in range(41))
        self.incomplete(f'<a href="/x?{query}">x</a>', "first 40 parameters")
        with mock.patch.object(scanning, "MAX_QUEUE", 2):
            self.incomplete("<a href=/a>a</a><a href=/b>b</a>", "more than 2 links")

    def test_a_probe_the_server_would_not_take(self):
        pages = {"/": (page("x", '<a href="/busy?q=1">x</a>'),), "/busy": ("slow down", 429)}
        with Site(pages) as site:
            code, data = scan(site.url + "/")
        self.assertEqual(code, 2)
        self.assertIn("answered 429", data["incomplete"][0])

    def test_a_large_file_that_is_not_html(self):
        pages = {"/": (page("x", '<a href="/big">big</a>'),),
                 "/big": ("a" * (1 << 21), 200, {}, {"Content-Type": "text/plain"})}
        with Site(pages) as site:
            code, data = scan(site.url + "/")
        self.assertEqual(code, 2)
        self.assertIn("very large", data["incomplete"][0])

    def test_left_alone_things_are_named(self):
        body = ('<a href="my file">a</a><a href="http://10.0.0.1/">b</a><a href="mailto:a@b.invalid">c</a>'
                '<form action=/s><input name=q><input name=token2></form>')
        _, code, data, hits = timed(body)
        self.assertIn("GET /my%20file", hits)
        self.assertIn("parameter token2", " ".join(data["skipped"]))
        self.assertIn("1 links to other hosts", data["skipped"][-1])

    def test_long_link_text_is_still_read(self):
        _, _, _, hits = timed(f'<a href="/x">{"word " * 500}<b>delete</b></a>')
        self.assertEqual(hits, ["GET /"])
