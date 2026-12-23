"""Command line. Exit codes: 0 nothing found, 1 findings, 2 error or incomplete."""

import argparse
import json
import math
import os
import shutil
import sys
import textwrap

from . import __version__, netguard, scan
from .checks import CONFIRMED
from .client import BadURL

ACCENT = "\x1b[38;5;35m"
BAD = "\x1b[38;5;197m"
MAYBE = "\x1b[38;5;222m"
DIM = "\x1b[38;5;245m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"

NOTE = "This covers five kinds of hole on the pages it reached. It is not proof there are no others."


def clean(text, limit=500):
    """Make untrusted text safe to print: no control, format or bidi characters."""
    text = "".join(c if c.isprintable() else "?" for c in str(text)[:limit + 1])
    return text if len(text) <= limit else text[:limit - 1] + "…"


def use_color(stream, no_color):
    if no_color or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return stream.isatty()


def wrap(text, width, first="", rest="  "):
    """Lines of first + text, continuation lines indented. No width: one line."""
    if not width:
        return [first + text]
    room = max(width - len(rest), 20) + len(rest)
    return textwrap.wrap(text, room, initial_indent=first, subsequent_indent=rest,
                         break_on_hyphens=False) or [first]


def render(report, color, width=None):
    def paint(code, text):
        return code + text + RESET if color else text

    def block(text, first="  ", rest="    ", limit=500):
        return wrap(clean(text, limit), width, first, rest)

    lines = [paint(ACCENT + BOLD, clean(report.target))]
    lines.append(f"{len(report.pages)} pages, {len(report.forms)} forms, "
                 f"{len(report.parameters)} parameters, {report.requests} requests")

    lines.append(paint(ACCENT, "Pages"))
    lines += [line for url in report.pages for line in block(url)]
    if report.forms:
        lines.append(paint(ACCENT, "Forms"))
        for form in report.forms:
            state = "sent" if form["sent"] else "not sent"
            lines += block(f"{form['method']} {form['action']} [{', '.join(form['parameters'])}] {state}")
    if report.parameters:
        lines.append(paint(ACCENT, "Parameters tested"))
        for item in report.parameters:
            lines += block(f"{item['method']} {item['url']}  {item['name']}")

    lines.append(paint(ACCENT, f"Findings: {len(report.findings)}"))
    for finding in report.findings:
        # Told apart by mark, word and colour, so it survives without colour.
        if finding.confidence == CONFIRMED:
            label = paint(BAD + BOLD, "[!] CONFIRMED")
        else:
            label = paint(MAYBE, "[?] possible ")
        where = f"{finding.method} {finding.url}"
        if finding.parameter:
            where += f"  parameter {finding.parameter}"
        lines.append(f"{label}  {finding.check}")
        lines += block(where, "    where: ", "           ")
        lines += block(finding.proof, "    proof: ", "           ", 700)
        lines += block(finding.fix, "    fix:   ", "           ")
    if not report.findings:
        lines.append("  nothing found by the checks that ran")

    if report.skipped:
        lines.append(paint(ACCENT, "Left alone"))
        lines += [paint(DIM, line) for item in report.skipped for line in block(item)]
    if report.incomplete:
        lines.append(paint(BAD + BOLD, "SCAN INCOMPLETE"))
        lines += [line for item in report.incomplete for line in block(item)]
    lines += wrap(NOTE, width)
    return "\n".join(lines) + "\n"


def emit(stream, text):
    """Write text, escaping what the stream's encoding cannot show."""
    if stream is None:
        raise OSError("no output stream")
    encoding = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(encoding, "backslashreplace").decode(encoding))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {clean(message)}\n")

    def _print_message(self, message, file=None):    # argparse would hide write errors
        if message:
            emit(file or sys.stderr, message)


def _number(kind, low):
    def read(text):
        value = kind(text)
        if not math.isfinite(value) or value < low:
            raise argparse.ArgumentTypeError(f"must be {low} or more")
        return value
    read.__name__ = "number"
    return read


def build_parser():
    p = Parser(prog="web-vuln-scanner", allow_abbrev=False,
               description="Find common web holes in a practice site you own. Lab addresses only.",
               epilog="Exit codes: 0 nothing found, 1 findings, 2 error or incomplete scan (even with "
                      "findings). Nothing found does not mean there are no holes.")
    p.add_argument("url", help="where to start, on a loopback or private address (quote it)")
    p.add_argument("--post-forms", action="store_true",
                   help="also send POST forms (this can change data on the target)")
    p.add_argument("--max-pages", type=_number(int, 1), default=scan.MAX_PAGES,
                   help=f"page limit (default {scan.MAX_PAGES})")
    p.add_argument("--max-seconds", type=_number(float, 1), default=scan.MAX_SECONDS,
                   help=f"time limit (default {scan.MAX_SECONDS:g})")
    p.add_argument("--delay", type=_number(float, 0), default=scan.DELAY,
                   help=f"seconds between requests (default {scan.DELAY})")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--no-color", action="store_true", help="never colour the output")
    p.add_argument("--version", action="version", version=f"web-vuln-scanner {__version__}")
    return p


def run(argv, lookup=netguard.lookup):
    """lookup is for tests; nothing on argv can set it, and the address check still applies."""
    args = build_parser().parse_args(argv)
    try:
        report = scan.Scanner(args.url, args.max_pages, args.max_seconds, args.delay,
                              args.post_forms, lookup).run()
    except BadURL as error:
        return _fail(args, str(error))
    except Exception as error:      # a traceback would exit 1, which means "findings"
        return _fail(args, f"internal error: {type(error).__name__}")
    if args.json:
        emit(sys.stdout, json.dumps({**report.as_dict(), "note": NOTE}, indent=2) + "\n")
    else:
        width = shutil.get_terminal_size().columns if sys.stdout.isatty() else None
        emit(sys.stdout, render(report, use_color(sys.stdout, args.no_color), width))
    if report.incomplete:
        return 2
    return 1 if report.findings else 0


def _fail(args, message):
    if args.json:
        emit(sys.stdout, json.dumps({"error": message}) + "\n")
    else:
        emit(sys.stderr, f"error: {clean(message)}\n")
    return 2


def main():
    """Any failure, including one while writing the result, exits 2."""
    try:
        try:
            code = run(sys.argv[1:])
        except SystemExit as stop:          # argparse: --help, --version, bad usage
            code = stop.code
        if sys.stdout is None:
            raise OSError("standard output is closed")
        sys.stdout.flush()
    except BaseException as error:
        code = 2
        try:
            if sys.stderr is not None:
                sys.stderr.write(f"error: could not finish ({type(error).__name__})\n")
                sys.stderr.flush()
        except Exception:
            pass
        os._exit(code)          # a normal exit would retry the failed write and complain
    sys.exit(code)
