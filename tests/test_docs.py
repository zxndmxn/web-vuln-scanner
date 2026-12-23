import re
import unittest

from .practice_site import Site
from .support import ROOT, run

README = (ROOT / "README.md").read_text(encoding="utf-8")


def steady(text):
    """Test values are random on every run."""
    return re.sub(r"(wvs[at])[0-9a-f]{8}", r"\1TOKEN", text)


class Readme(unittest.TestCase):
    def test_the_example_is_real_output(self):
        shown = re.search(r"^```text\n((?:.*\n)*?)```$", README, re.M).group(1)
        with Site() as site:
            code, out, _ = run(site.url + "/vuln/", "--delay", "0")
        self.assertEqual(code, 1)
        self.assertIn(steady(shown), steady(out.replace(str(site.port), "8000")))

    def test_no_long_dashes(self):
        files = [p for p in ROOT.rglob("*") if p.suffix in (".py", ".md", ".toml", ".svg")]
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(chr(0x2014), text, path)
            self.assertNotIn(chr(0x2013), text, path)
