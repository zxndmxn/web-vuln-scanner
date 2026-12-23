"""Public addresses are refused however they are reached."""

import socket
import unittest
from unittest import mock

from web_vuln_scanner import netguard

from .practice_site import Site, page
from .support import run, scan

PUBLIC = "93.184.216.34"


def watch_connects():
    """Record every address a socket is connected to."""
    seen = []
    real = socket.socket.connect

    def connect(sock, address):
        seen.append(address[0])
        if not netguard.is_lab(address[0]):
            raise AssertionError(f"connected out to {address[0]}")
        return real(sock, address)

    return seen, mock.patch.object(socket.socket, "connect", connect)


class Addresses(unittest.TestCase):
    def test_only_lab_addresses_pass(self):
        for address in ("127.0.0.1", "10.1.2.3", "172.31.0.9", "192.168.1.1", "::1", "fd12::5"):
            self.assertTrue(netguard.is_lab(address), address)
        for address in (PUBLIC, "8.8.8.8", "0.0.0.0", "169.254.169.254", "100.64.0.1", "172.32.0.1",
                        "224.0.0.1", "255.255.255.255", "::", "2606:4700::1111", "fe80::1",
                        "::ffff:8.8.8.8", "::ffff:127.0.0.1", "64:ff9b::808:808", "fd00:ec2::254",
                        "fd12::5%eth0", "not-an-address"):
            self.assertFalse(netguard.is_lab(address), address)


class Refusals(unittest.TestCase):
    def test_a_public_address(self):
        seen, patch = watch_connects()
        with patch:
            for url in (f"http://{PUBLIC}/", "http://[2606:4700::1111]/", "https://8.8.8.8:8443/"):
                code, data = scan(url)
                self.assertEqual(code, 2, url)
                self.assertIn("refused", data["incomplete"][0])
                self.assertEqual(data["requests"], 0)
        self.assertEqual(seen, [])

    def test_a_name_that_is_public(self):
        seen, patch = watch_connects()
        with patch:
            code, data = scan("http://lab.test/", lookup=lambda host, port: [PUBLIC])
        self.assertEqual((code, seen), (2, []))

    def test_a_name_with_one_public_answer(self):
        seen, patch = watch_connects()
        with patch:
            code, _ = scan("http://lab.test/", lookup=lambda host, port: ["127.0.0.1", PUBLIC])
        self.assertEqual((code, seen), (2, []))

    def test_a_redirect_to_a_public_address(self):
        seen, patch = watch_connects()
        pages = {"/go": ("", 302, {}, {"Location": f"http://{PUBLIC}/"})}
        with Site(pages) as site, patch:
            code, data = scan(site.url + "/go")
        self.assertEqual(code, 2)
        self.assertIn("refused", data["incomplete"][0])
        self.assertEqual(set(seen), {"127.0.0.1"})

    def test_a_link_and_a_form_to_a_public_address(self):
        seen, patch = watch_connects()
        body = page("x", f'<a href="http://{PUBLIC}/?a=1">a</a><a href="//{PUBLIC}/">b</a>'
                         f'<base href="http://{PUBLIC}/"><form action="/s"><input name="q"></form>')
        with Site({"/x": (body,)}) as site, patch:
            scan(site.url + "/x")
        self.assertEqual(set(seen), {"127.0.0.1"})

    def test_a_name_that_changes_to_a_public_address(self):
        answers = []

        def lookup(host, port):
            answers.append("127.0.0.1" if len(answers) < 3 else PUBLIC)
            return [answers[-1]]

        seen, patch = watch_connects()
        with Site() as site, patch:
            code, data = scan(f"http://lab.test:{site.port}/", lookup=lookup)
            hits = len(site.hits)
        self.assertEqual(code, 2)
        self.assertIn(f"refused {PUBLIC}", data["incomplete"][0])
        self.assertEqual((hits, seen), (3, ["127.0.0.1"] * 3))

    def test_a_redirect_after_the_name_changes(self):
        answers = iter(["127.0.0.1", PUBLIC])
        pages = {"/go": ("", 302, {}, {"Location": "/next"})}
        with Site(pages) as site:
            code, data = scan(f"http://lab.test:{site.port}/go",
                              lookup=lambda host, port: [next(answers, PUBLIC)])
            self.assertEqual(site.hits, ["GET /go"])
        self.assertEqual(code, 2)

    def test_a_name_that_moves_to_another_lab_machine(self):
        answers = iter(["127.0.0.1"])
        with Site() as site:
            code, data = scan(f"http://lab.test:{site.port}/",
                              lookup=lambda host, port: [next(answers, "10.9.9.9")])
        self.assertEqual(code, 2)
        self.assertIn("moved", data["incomplete"][0])

    def test_the_connected_address_is_checked_too(self):
        with Site() as site, mock.patch.object(socket.socket, "getpeername", lambda s: (PUBLIC, 80)):
            code, data = scan(site.url + "/")
            self.assertEqual(site.hits, [])
        self.assertEqual(code, 2)

    def test_no_switch_turns_it_off(self):
        with mock.patch.dict("os.environ", {"http_proxy": f"http://{PUBLIC}:80", "WVS_ALLOW_PUBLIC": "1"}):
            self.assertEqual(run(f"http://{PUBLIC}/")[0], 2)
            with Site() as site:
                self.assertEqual(scan(site.url + "/safe/")[0], 0)
        _, out, _ = run("--help")
        self.assertNotIn("allow", out.lower())
