"""Read links and forms out of HTML. Nothing on a page is ever executed."""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

# Words that suggest following a link changes or ends something.
_RISKY = frozenset("""
logout logoff signout delete del remove destroy drop reset setup purge wipe
erase truncate kill shutdown reboot restart disable deactivate revoke
unsubscribe uninstall clear terminate
""".split())


MAX_LINKS = 2000                                    # per page
MAX_FORMS = 50                                      # per page
MAX_FIELDS = 200                                    # per form
MAX_NAME = 200
MAX_VALUE = 10000


def risky(*texts):
    """The word that makes this look like logout or delete, or None."""
    for text in texts:
        text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text or "")
        words = re.findall(r"[a-z]+", text.lower())
        joined = [a + b for a, b in zip(words, words[1:]) if b in ("out", "off")]
        for word in words + joined:
            if word in _RISKY:
                return word
    return None


@dataclass
class Form:
    action: str
    method: str
    fields: dict = field(default_factory=dict)      # name -> default value
    testable: list = field(default_factory=list)    # names a test value may go in
    words: list = field(default_factory=list)       # button labels and hidden values
    login: bool = False
    upload: bool = False
    elsewhere: bool = False                         # a button overrides where it goes
    cut: bool = False                               # not all of it was read: never send it


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.links = []                             # [href, pieces of link text]
        self.forms = []
        self.base = None
        self.cut = set()                            # which limits were hit
        self.broken = False
        self._form = self._link = self._button = self._select = self._area = None
        try:
            self.feed(html)
            self.close()
        except Exception:                           # broken markup: keep what was read
            self.broken = True

    def _add_link(self, href, text):
        if len(self.links) >= MAX_LINKS:
            self.cut.add(f"only the first {MAX_LINKS} links were followed")
            return None
        link = [href, [text]]
        self.links.append(link)
        return link

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in reversed(attrs)}    # a browser keeps the first
        if tag == "a" and "href" in a:
            self._link = self._add_link(a["href"], a.get("title", ""))
        elif tag in ("area", "iframe", "frame"):
            self._add_link(a.get("href") or a.get("src", ""), "")
        elif tag == "base" and self.base is None:
            self.base = a.get("href") or None
        elif tag == "form":
            self._form = Form(a.get("action", ""), a.get("method", "get").lower())
            if len(self.forms) < MAX_FORMS:
                self.forms.append(self._form)
            else:
                self.cut.add(f"only the first {MAX_FORMS} forms were read")
        elif self._form is not None:
            self._control(tag, a)

    def _control(self, tag, a):
        form, name = self._form, a.get("name", "")
        kind = a.get("type", "text").lower() if tag == "input" else tag
        value = a.get("value", "")
        if (len(name) > MAX_NAME or len(value) > MAX_VALUE
                or (name and name not in form.fields and len(form.fields) >= MAX_FIELDS)):
            form.cut = True
            self.cut.add(f"a form is too big to read whole (over {MAX_FIELDS} fields, or a very "
                         "long name or value), so it was not sent")
            return
        if a.get("formaction") or a.get("formmethod"):
            form.elsewhere = True
        if kind == "password":
            form.login = True
        elif kind == "file":
            form.upload = True
        elif kind in ("submit", "button", "image", "reset"):
            form.words += [value, name]
            if tag == "button":
                self._button = form
            if name and kind == "submit":
                form.fields.setdefault(name, value)
        elif tag == "select" and name:
            self._select = name
            form.fields[name] = ""
            form.testable.append(name)
        elif tag == "option" and self._select:
            if not form.fields[self._select] or "selected" in a:
                form.fields[self._select] = value
        elif tag in ("input", "textarea") and name:
            if kind == "hidden":
                form.words.append(value)
                form.fields[name] = value           # kept as sent: often a token
                return
            if kind in ("checkbox", "radio"):
                form.fields.setdefault(name, value or "on")
            else:
                form.fields[name] = value or {"number": "1", "email": "a@example.invalid"}.get(kind, "test")
            if name not in form.testable:
                form.testable.append(name)
            if tag == "textarea":
                self._area = name

    def handle_endtag(self, tag):
        if tag == "a":
            self._link = None
        elif tag == "form":
            self._form = self._button = self._select = self._area = None
        elif tag == "button":
            self._button = None
        elif tag == "select":
            self._select = None
        elif tag == "textarea":
            self._area = None

    def handle_data(self, data):
        if self._link is not None:
            self._link[1].append(data)
        if self._button is not None:
            self._button.words.append(data)
