"""What a browser would run in a page, and what it would only show.

A page that repeats your text is dangerous only if that text becomes code. This reads the
page the way a browser does and keeps the code: scripts, on… handlers and javascript: links.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser

_ONLY_TEXT = {"iframe", "noembed", "noframes", "noscript", "plaintext", "template", "textarea", "title", "xmp"}
_LINKS = {("a", "href"), ("a", "xlink:href"), ("area", "href"), ("button", "formaction"), ("form", "action"),
          ("iframe", "src"), ("input", "formaction")}
_LINK_CODE = re.compile(r"[\x00-\x20]*javascript:(.*)", re.IGNORECASE | re.DOTALL)


def live(page: str) -> list[tuple[str, str]]:
    """Each piece of code the browser would run, with the markup that carries it."""
    reader = _Reader()
    try:
        reader.feed(page)
        reader.close()
    except AssertionError:
        pass  # html.parser gives up on some malformed declarations: keep what it read
    return [(code, markup) for code, markup in reader.found if code.strip()]


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[tuple[str, str]] = []
        self._inside = self._script = self._text = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._inside:
            return
        markup, has = self.get_starttag_text() or "", {}
        for name, value in attrs:
            has.setdefault(name, value or "")
        for name, value in has.items():
            link = (tag, name) in _LINKS and _LINK_CODE.match(re.sub(r"[\t\r\n]", "", value))
            if link or name.startswith("on"):
                self.found.append((link[1] if link else value, markup))
        if tag in _ONLY_TEXT:
            self._inside = tag
        elif tag == "script":
            self._inside, self._text = tag, ""
            if re.fullmatch(r"|module|.*(java|ecma)script.*", has.get("type", "").strip().lower()):
                if "src" in has:
                    self.found.append((has["src"], markup))
                else:
                    self._script = markup

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self._script:
            self._text += data

    def handle_endtag(self, tag: str) -> None:
        if tag != self._inside:
            return
        if self._script:
            self.found.append((self._text, f"{self._script}{self._text}</script>"))
        self._inside = self._script = ""
