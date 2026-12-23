"""Staying in bounds, leaving things alone, limits and exit codes."""

import json
import time
import unittest
from urllib.parse import unquote_plus

from .practice_site import Site, page
from .support import run, scan

FORMS = page("f", """
<a href="/logout">Log out</a> <a href="/item?action=delete&id=1">x</a>
<a href="/a/1">Sign Out</a> <a href="/removeUser">user</a>
<form method="post" action="/post"><input name="q"></form>
<form method="get" action="/login"><input name="u"><input type="password" name="p"></form>
<form method="post" action="/up" enctype="multipart/form-data"><input type="file" name="f"></form>
<form action="/danger"><input name="id"><button>Delete</button></form>
<form action="/search"><input name="q"><input type="hidden" name="csrf_token" value="abc"></form>
""")


class LeftAlone(unittest.TestCase):
    def setUp(self):
        self.pages = {"/": (FORMS,)}

    def test_logout_delete_login_upload_and_post(self):
        with Site(self.pages) as site:
            _, data = scan(site.url + "/")
            hits = " ".join(site.hits)
        for path in ("logout", "delete", "/a/1", "removeUser", "/post", "/login", "/up", "/danger"):
            self.assertNotIn(path, hits)
        self.assertNotIn("POST", hits)
        self.assertIn("GET /search?", hits)
        self.assertEqual(sum(f["sent"] for f in data["forms"]), 1)
        self.assertTrue(all("csrf_token=abc" in h for h in hits.split() if h.startswith("/search?")))

    def test_post_needs_opting_in(self):
        with Site(self.pages) as site:
            scan(site.url + "/", "--post-forms")
            posts = [h for h in site.hits if h.startswith("POST")]
        self.assertEqual(set(posts), {"POST /post"})

    def test_a_hole_behind_post(self):
        body = page("p", '<form method="post" action="/vuln/xss"><input name="q"></form>')
        with Site({"/p": (body,)}) as site:
            self.assertEqual(scan(site.url + "/p", "--max-pages", "1")[0], 0)
            _, data = scan(site.url + "/p", "--post-forms")
        self.assertIn(("reflected-xss", "POST"), [(f["check"], f["method"]) for f in data["findings"]])

    def test_test_values_are_harmless(self):
        with Site() as site:
            scan(site.url + "/")
            sent = unquote_plus(" ".join(site.hits)).lower()
        for word in ("<script", "javascript:", "onerror", "onload", "union", "select ", "sleep(", "drop ", "--", "../"):
            self.assertNotIn(word, sent)


class Limits(unittest.TestCase):
    def test_page_limit_is_incomplete_even_with_findings(self):
        with Site() as site:
            code, data = scan(site.url + "/vuln/", "--max-pages", "2")
        self.assertEqual((code, len(data["pages"]), data["complete"]), (2, 2, False))
        self.assertTrue(data["findings"])

    def test_time_limit(self):
        with Site() as site:
            code, data = run(site.url + "/", "--json", "--delay", "0.4", "--max-seconds", "1")[:2]
        self.assertEqual(code, 2)
        self.assertIn("time limit", json.loads(data)["incomplete"][-1])

    def test_slow_by_default(self):
        with Site() as site:
            start = time.monotonic()
            run(site.url + "/safe/headers", "--max-pages", "3")
            self.assertGreaterEqual(time.monotonic() - start, 0.5 * (len(site.hits) - 1))

    def test_nothing_listening(self):
        with Site() as site:
            url = site.url
        code, data = scan(url + "/")
        self.assertEqual((code, data["findings"]), (2, []))

    def test_start_page_missing(self):
        with Site() as site:
            self.assertEqual(scan(site.url + "/nope")[0], 2)

    def test_hostile_pages_do_not_crash(self):
        body = "<a href='http://[bad'>x</a><a href='//:99999'>y</a><![x <form><input name=q><" + "<a " * 5000
        links = page("m", "".join(f'<a href="/n{i}?p{i}=1">n</a>' for i in range(3000)))
        with Site({"/bad": (body,), "/many": (links,)}) as site:
            self.assertEqual(scan(site.url + "/bad")[0], 0)
            code, data = scan(site.url + "/many", "--max-pages", "3")
        self.assertEqual(code, 2)

    def test_bad_input(self):
        for url in ("ftp://127.0.0.1/", "127.0.0.1", "http://user:pw@127.0.0.1/", "http://127.0.0.1:99999/",
                    "http://127.0.0.1/\r\nX: y", "http://[::1", ""):
            code, out, err = run(url)
            self.assertEqual((code, out), (2, ""), url)
            self.assertTrue(err.startswith("error:"))
        for argv in (("--max-pages", "0"), ("--delay", "-1"), ("--max-seconds", "nan")):
            self.assertEqual(run("http://127.0.0.1/", *argv)[0], 2)

    def test_never_says_secure(self):
        with Site() as site:
            _, out, _ = run(site.url + "/safe/", "--delay", "0")
        self.assertIn("not proof", out)
        self.assertNotIn("secure", out.lower())
