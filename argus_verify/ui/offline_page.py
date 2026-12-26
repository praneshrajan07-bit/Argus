"""An exported page as one file: it opens by double click, and it notices when somebody has changed it.

A browser refuses a script or a style sheet that lies beside a page opened from disk, once the page pins its hash. Exported
pages therefore came up bare and unchecked, and still said "verified". Here both go inside the page, and the page's own
policy admits those two and nothing else: there is no address it could load from, and none it could send to.

The page carries a fingerprint of everything it shows. Its script takes that fingerprint again on opening. One changed name,
figure or colour turns the page red and is marked. Until that has happened, the page says that it was not checked.

This finds changes. It does not prove who made the page: whoever can rewrite all of it can rewrite the check too. The proof
is the sealed file, and `argus verify` checks it.
"""
from __future__ import annotations

import json
import re
from html import escape, unescape
from html.parser import HTMLParser

from ..canonical import domain_sha256
from .html_renderer import load_inspector_asset_text
from .security import compute_sri_sha384

PAGE_DOMAIN = b"argus.page.v1"
_FINGERPRINT_ID = "argus-page-fingerprint"
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_UNREADABLE = frozenset({"noscript", "template", "iframe", "object", "embed", "frame", "portal"})  # a browser reads these its own way
_SPACES = re.compile(r"[ \t\n\r\f]+")
_NOT_CHECKED = (
    "This page has not been checked yet. It checks itself when it opens in a browser. If this line stays, nothing was checked: "
    "do not rely on the page."
)


def _plain(text: str) -> str:
    return _SPACES.sub(" ", text).strip(" ")


class _Walk(HTMLParser):
    """Everything a page shows, in order. `whatThePageShows` in `inspector.js` walks it the same way."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.words: list[str] = []
        self._text: list[str] = []
        self._open: list[str] = []
        self._place = ""  # "", "title" or "body"
        self._unshown = False  # inside a style sheet or the page's own script

    def _flush(self) -> None:
        if text := _plain("".join(self._text)):
            self.words.append(text)
        self._text.clear()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _UNREADABLE:
            raise ValueError(f"A page with <{tag}> cannot be exported as one file")
        if tag in ("title", "body") and not self._place:
            self._place = tag
            return
        if self._place != "body":
            return
        named = dict(reversed([(name.lower(), value or "") for name, value in attrs]))  # of two alike a browser keeps the first
        if tag == "style" or (tag == "script" and (named.get("type") != "application/json" or named.get("id") == _FINGERPRINT_ID)):
            self._unshown = True
            return
        self._flush()
        self.words.append("<" + tag + "".join(f" {pair}" for pair in sorted(f"{name}={value}" for name, value in named.items())))
        if tag in _VOID:
            self.words.append(">")
        else:
            self._open.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if self._place == "body" and tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if self._unshown:
            self._unshown = False
        elif tag == self._place == "title":
            self._flush()
            self._place = ""
        elif self._place == "body":
            self._flush()
            if tag == "body":
                if self._open:
                    raise ValueError(f"<{self._open[-1]}> is never closed")
                self._place = "done"
            elif not self._open or self._open.pop() != tag:
                raise ValueError(f"</{tag}> closes nothing")
            else:
                self.words.append(">")

    def handle_data(self, data: str) -> None:
        if self._place in ("title", "body") and not self._unshown:
            self._text.append(data)


def _mark(word: str) -> str:
    """Four digits that say which word changed. The fingerprint, not these, says whether one did."""
    value = 2166136261
    for ch in word:
        value = ((value ^ ord(ch)) * 16777619) & 0xFFFFFFFF
    return f"{(value ^ (value >> 16)) & 0xFFFF:04x}"


def page_fingerprint(page: str) -> tuple[str, str]:
    """`(fingerprint, marks)` of everything `page` shows."""
    walk = _Walk()
    walk.feed(page)
    walk.close()
    return domain_sha256(PAGE_DOMAIN, *(word.encode("utf-8") for word in walk.words)), "".join(_mark(word) for word in walk.words)


def _once(pattern: str, replacement: str, page: str, *, needed: bool = True) -> str:
    changed, count = re.subn(pattern, lambda _: replacement, page, count=2, flags=re.DOTALL)
    if count != 1 and (needed or count):
        raise ValueError(f"Expected one {pattern!r} in the page, found {count}")
    return changed


def as_one_file(page: str) -> str:
    """`page` with its style and script inside, able to check itself, and not green before it has."""
    style, script = load_inspector_asset_text("inspector.css").replace("\r\n", "\n"), load_inspector_asset_text("inspector.js").replace("\r\n", "\n")
    if "</style" in style.lower() or "</script" in script.lower():
        raise ValueError("The page's own style or script would end early inside it")
    policy = (
        f"default-src 'none'; script-src '{compute_sri_sha384(script)}'; style-src '{compute_sri_sha384(style)}'; img-src data:; "
        "base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
    )
    page = page.replace("\r\n", "\n")
    page = _once(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">', f'<meta http-equiv="Content-Security-Policy" content="{escape(policy)}">', page)
    page = _once(r'<link rel="stylesheet"[^>]*>', f"<style>{style}</style>", page)
    page = _once(r'\s*<script src="[^"]*"[^>]*></script>', "", page, needed=False)

    banner = re.search(r'<section id="verdict-banner" class="verdict-banner (verdict-[a-z-]+)"', page)
    token = re.search(r'<span id="verdict-token" class="verdict-token">([^<]*)</span>', page)
    if banner is None or token is None:
        raise ValueError("The page has no verdict to check")
    if banner.group(1) == "verdict-approved":  # green only after the check; every other colour already warns
        page = page.replace(banner.group(0), f'<section id="verdict-banner" class="verdict-banner verdict-pending" data-after-check="{banner.group(1)}"', 1)
        said = escape(unescape(token.group(1)), quote=True)
        page = page.replace(token.group(0), f'<span id="verdict-token" class="verdict-token" data-after-check="{said}">[NOT CHECKED YET]</span>', 1)
    at = page.index("</section>", page.index('<section id="verdict-banner"'))
    page = f'{page[:at]}<p id="page-check" class="page-check" role="status">{_NOT_CHECKED}</p>\n  {page[at:]}'

    fingerprint, marks = page_fingerprint(page)
    kept = json.dumps({"marks": marks, "sha256": fingerprint}, separators=(",", ":"))
    return _once(r"</body>", f'<script id="{_FINGERPRINT_ID}" type="application/json">{kept}</script>\n<script>{script}</script>\n</body>', page)
