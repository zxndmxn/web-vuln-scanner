"""One folder is one finding, and one parameter is one row."""

import unittest
from unittest import mock

from . import practice_site
from .practice_site import Site, page
from .support import scan


def listing(sort):
    return page("Index of /", f'<h1>Index of /</h1><a href="{sort}">Name</a> <a href="a.txt">a.txt</a>')


class Once(unittest.TestCase):
    def test_a_sorted_view_is_the_same_folder(self):
        original = practice_site.Handler.route

        def route(handler, path, query):
            if path != "/":
                return original(handler, path, query)
            # As Apache does at the top folder: only the unsorted view links to O=D.
            return handler.reply(listing("?C=N;O=A" if query else "?C=N;O=D"))

        # Whichever view is visited first, the confirmed one is reported.
        for start in ("/", "/?C=N;O=D"):
            with mock.patch.object(practice_site.Handler, "route", route), Site() as site:
                _, data = scan(site.url + start)
                self.assertGreater(len([h for h in site.hits if h.startswith("GET /?") or h == "GET /"]), 1)
            found = [f for f in data["findings"] if f["check"] == "directory-listing"]
            self.assertEqual([f["confidence"] for f in found], ["confirmed"], start)

    def test_a_parameter_is_listed_once(self):
        body = page("x", '<a href="/x?a=1">1</a><a href="/x?a=1&b=2">2</a>')
        with Site({"/": (body,), "/x": (page("x", "ok"),)}) as site:
            _, data = scan(site.url + "/")
        self.assertEqual(sorted(p["name"] for p in data["parameters"]), ["a", "b"])
