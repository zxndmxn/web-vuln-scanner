"""A tiny site with five planted holes and a safe twin of each. 127.0.0.1 only.

    python3 -m tests.practice_site          # serves on http://127.0.0.1:8000/
"""

import html
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SECURE = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def page(title, body):
    return f"<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>"


def menu(kind):
    return page(kind, "".join(f'<p><a href="/{kind}/{path}">{path}</a></p>' for path in (
        "xss?q=hello", "sql?id=1", f"redirect?next=/{kind}/", "headers", "files/")))


def lookup_item(sql, values=()):
    db = sqlite3.connect(":memory:")
    try:
        db.execute("create table items (id text, name text)")
        db.execute("insert into items values ('1', 'lamp')")
        return [name for (name,) in db.execute(sql, values)]
    finally:
        db.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, status=200, headers=SECURE, extra={}):
        data = body.encode()
        self.send_response(status)
        for name, value in {"Content-Type": "text/html; charset=utf-8", **headers, **extra,
                            "Content-Length": str(len(data))}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.hits.append(f"{self.command} {self.path}")
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        self.route(parts.path, query)

    def do_POST(self):
        self.server.hits.append(f"{self.command} {self.path}")
        sent = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        query = {k: v[0] for k, v in parse_qs(sent, keep_blank_values=True).items()}
        self.route(urlsplit(self.path).path, query)

    def route(self, path, query):
        extra = self.server.pages.get(path)
        if extra is not None:
            return self.reply(*extra)
        if path == "/":
            return self.reply(page("practice", '<a href="/vuln/">holes</a> <a href="/safe/">twins</a>'))
        kind, _, name = path.lstrip("/").partition("/")
        if kind not in ("vuln", "safe"):
            return self.reply(page("404", "not here"), 404)
        safe = kind == "safe"
        if name == "":
            return self.reply(menu(kind))
        if name == "xss":
            value = query.get("q", "")
            if safe:
                value = html.escape(value)
            return self.reply(page("search", f'<p>You searched for {value}</p><input value="{value}">'))
        if name == "sql":
            value = query.get("id", "")
            try:
                if safe:
                    found = lookup_item("select name from items where id = ?", (value,))
                else:
                    found = lookup_item(f"select name from items where id = '{value}'")
            except sqlite3.Error as error:
                return self.reply(page("error", f"sqlite3.OperationalError: {html.escape(str(error))}"), 500)
            return self.reply(page("item", f"<p>{html.escape(', '.join(found)) or 'none'}</p>"))
        if name == "redirect":
            goes = query.get("next", "/")
            if safe and not (goes.startswith("/") and not goes.startswith("//") and "\\" not in goes):
                goes = "/"
            goes = goes.replace("\r", "").replace("\n", "")
            return self.reply("", 302, extra={"Location": goes})
        if name == "headers":
            return self.reply(page("headers", "<p>hello</p>"), headers=SECURE if safe else {})
        if name == "files/":
            if safe:
                return self.reply(page("403 Forbidden", "<h1>Forbidden</h1>"), 403)
            return self.reply(page("Index of /vuln/files", "<h1>Index of /vuln/files</h1><pre>"
                                   '<a href="/vuln/">Parent Directory</a>\n'
                                   '<a href="notes.txt">notes.txt</a></pre>'))
        if name == "files/notes.txt" and not safe:
            return self.reply("practice file", extra={"Content-Type": "text/plain"})
        return self.reply(page("404", "not here"), 404)


class Site:
    """with Site() as site: site.url, site.hits. pages adds or replaces paths."""

    def __init__(self, pages=None, port=0):
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.server.hits = self.hits = []
        self.server.pages = pages or {}
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    with Site(port=int(sys.argv[1]) if len(sys.argv) > 1 else 8000) as site:
        print(f"practice site with real holes on {site.url}/  (Ctrl+C stops)")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
