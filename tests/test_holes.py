import unittest
from urllib.parse import urlsplit

from .practice_site import Site, page
from .support import run, scan

HOLES = {
    "reflected-xss": "/vuln/xss",
    "sql-error": "/vuln/sql",
    "open-redirect": "/vuln/redirect",
    "missing-headers": "/vuln/headers",
    "directory-listing": "/vuln/files/",
}


def found(data):
    return sorted((f["check"], urlsplit(f["url"]).path) for f in data["findings"])


class FiveHolesFiveTwins(unittest.TestCase):
    def test_every_hole_and_nothing_else(self):
        with Site() as site:
            code, data = scan(site.url + "/")
        self.assertEqual(code, 1, data["incomplete"])
        self.assertEqual(found(data), sorted(HOLES.items()))
        for finding in data["findings"]:
            self.assertEqual(finding["confidence"], "confirmed")
            self.assertTrue(finding["proof"] and finding["fix"])

    def test_quiet_on_every_safe_twin(self):
        with Site() as site:
            code, data = scan(site.url + "/safe/")
        self.assertEqual((code, data["findings"], data["incomplete"]), (0, [], []))
        visited = {urlsplit(u).path for u in data["pages"]}
        for path in HOLES.values():
            self.assertIn(path.replace("/vuln/", "/safe/"), visited)
        tested = {(urlsplit(p["url"]).path, p["name"]) for p in data["parameters"]}
        self.assertEqual(tested, {("/safe/xss", "q"), ("/safe/sql", "id"), ("/safe/redirect", "next")})


class Confidence(unittest.TestCase):
    def test_reflection_inside_textarea_is_only_possible(self):
        class Echo(dict):
            def get(self, path, default=None):
                return default
        from . import practice_site
        original = practice_site.Handler.route

        def route(handler, path, query):
            if path == "/area":
                return handler.reply(page("a", f"<textarea>{query.get('q', '')}</textarea>"))
            return original(handler, path, query)

        practice_site.Handler.route = route
        try:
            with Site() as site:
                code, data = scan(site.url + "/area?q=1")
        finally:
            practice_site.Handler.route = original
        self.assertEqual(code, 1)
        self.assertEqual([f["confidence"] for f in data["findings"]], ["possible"])

    def test_the_two_look_different_without_colour(self):
        pages = {"/": (page("Index of /x", "no list"),),
                 "/vuln/": (page("v", '<a href="/">x</a>'),)}
        with Site(pages) as site:
            _, out, _ = run(site.url + "/", "--delay", "0")
        self.assertIn("[?] possible   directory-listing", out)
        with Site() as site:
            _, out, _ = run(site.url + "/vuln/files/", "--delay", "0", "--max-pages", "1")
        self.assertIn("[!] CONFIRMED  directory-listing", out)

    def test_colour_is_jade_on_a_terminal_only(self):
        with Site() as site:
            _, coloured, _ = run(site.url + "/safe/", "--delay", "0", tty=True)
            _, plain, _ = run(site.url + "/safe/", "--delay", "0")
        self.assertIn("\x1b[38;5;35m", coloured)
        self.assertNotIn("\x1b", plain)
