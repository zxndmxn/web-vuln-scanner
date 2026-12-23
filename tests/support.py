import contextlib
import io
import json
from pathlib import Path

from web_vuln_scanner import cli

ROOT = Path(__file__).resolve().parent.parent


class Terminal(io.StringIO):
    def isatty(self):
        return True


def run(*argv, tty=False, **options):
    out, err = (Terminal() if tty else io.StringIO()), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.run(list(argv), **options)
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def scan(url, *argv, **options):
    code, out, _ = run(url, "--json", "--delay", "0", *argv, **options)
    return code, json.loads(out)
