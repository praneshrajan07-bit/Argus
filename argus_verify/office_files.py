"""Read the words of a Word file and the cells of an Excel file, with nothing but the standard library.

Neither is rendered. What a reader could miss is said in plain notes: tracked changes, hidden text, comments, hidden rows.
"""
from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET  # noqa: S405 - every part goes through decode_safe_xml_text, which refuses DTDs and entities
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import NoReturn

from .canonical import CanonicalError, decode_safe_xml_text

MAX_PART_BYTES = 80 * 1024 * 1024
MAX_PARTS = 5_000
MAX_COLUMNS = 512

_BUILT_IN_DATES = frozenset({14, 15, 16, 17, 18, 19, 20, 21, 22, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58})
_NOT_LETTERS_OF_A_DATE = re.compile(r'"[^"]*"|\\.|_.|\*.|\[[^\]]*\]')


class OfficeFileError(ValueError):
    """The file cannot be read. The message says why, in plain words."""


@dataclass(frozen=True)
class WordText:
    """The text of a document, and what a reader should know about it."""

    text: str
    notes: tuple[str, ...]


@dataclass(frozen=True)
class Sheet:
    """One sheet as rows of text. `rows[0]` is row 1, so row numbers stay those of the file."""

    name: str
    rows: tuple[tuple[str, ...], ...]
    notes: tuple[str, ...]


def _broken(what: str) -> NoReturn:
    raise OfficeFileError(f"This {what} file is damaged or not what its name says. Open it, save it again and try once more.")


class _Parts:
    """The files inside an Office file."""

    def __init__(self, raw: bytes, what: str) -> None:
        self.what = what
        try:
            self._zip = zipfile.ZipFile(io.BytesIO(raw))
        except zipfile.BadZipFile:
            _broken(what)
        members = self._zip.infolist()
        if len(members) > MAX_PARTS:
            _broken(what)
        self._sizes = {m.filename: m.file_size for m in members}

    def __contains__(self, name: str) -> bool:
        return name in self._sizes

    def names(self, pattern: str) -> list[str]:
        return sorted(n for n in self._sizes if re.fullmatch(pattern, n))

    def tree(self, name: str) -> ET.Element:
        if self._sizes.get(name, 0) > MAX_PART_BYTES:
            raise OfficeFileError(f"This {self.what} file is too large to read.")
        try:
            with self._zip.open(name) as part:
                raw = part.read(MAX_PART_BYTES + 1)
            if len(raw) > MAX_PART_BYTES:
                raise OfficeFileError(f"This {self.what} file is too large to read.")
            return ET.fromstring(decode_safe_xml_text(raw))  # noqa: S314
        except (KeyError, zipfile.BadZipFile, ET.ParseError, CanonicalError, RuntimeError, EOFError, OSError):
            _broken(self.what)


def _local(element: ET.Element) -> str:
    return element.tag.rpartition("}")[2] if isinstance(element.tag, str) else ""


def _attribute(element: ET.Element, name: str) -> str | None:
    return next((value for key, value in element.attrib.items() if key.rpartition("}")[2] == name), None)


def _child(element: ET.Element, name: str) -> ET.Element | None:
    return next((c for c in element if _local(c) == name), None)


# ── Word ─────────────────────────────────────────────────────────────────────────────────────────


class _Reader:
    """Walks a document and writes down what a person would read, as if every tracked change were accepted."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.tracked = self.hidden = False

    def body(self, element: ET.Element) -> None:
        for child in element:
            kind = _local(child)
            if kind == "p":
                self.paragraph(child)
            elif kind == "tbl":
                self.table(child)
            elif kind in ("del", "moveFrom"):
                self.tracked = True
            elif kind not in ("Fallback", "sectPr"):
                self.tracked = self.tracked or kind in ("ins", "moveTo")
                self.body(child)

    def paragraph(self, element: ET.Element) -> None:
        properties = _child(element, "pPr")
        listed = properties is not None and _child(properties, "numPr") is not None
        inside: list[ET.Element] = []
        text = "".join(self.words(element, inside))
        if text.strip():
            self.lines.append(("- " if listed and not re.match(r"\s*(?:[-•*]|\(?\w{1,3}[.)])\s", text) else "") + text)
        else:
            self.lines.append("")
        for box in inside:  # a text box hangs on a paragraph; its words stand on their own
            self.body(box)

    def words(self, element: ET.Element, inside: list[ET.Element]) -> Iterator[str]:
        for child in element:
            kind = _local(child)
            if kind == "t":
                yield child.text or ""
            elif kind in ("tab", "ptab"):
                yield " "
            elif kind in ("br", "cr"):
                yield "\n"
            elif kind == "noBreakHyphen":
                yield "-"
            elif kind in ("del", "moveFrom"):
                self.tracked = True
            elif kind == "txbxContent":
                inside.append(child)
            elif kind not in ("Fallback", "delText", "instrText", "pPr", "softHyphen"):
                if kind == "r" and (look := _child(child, "rPr")) is not None and (vanish := _child(look, "vanish")) is not None and _attribute(vanish, "val") not in ("0", "false"):
                    self.hidden = True
                self.tracked = self.tracked or kind in ("ins", "moveTo")
                yield from self.words(child, inside)

    def table(self, element: ET.Element) -> None:
        for row in (r for r in element.iter() if _local(r) == "tr"):
            cells = []
            for cell in (c for c in row if _local(c) == "tc"):
                part = _Reader()
                part.body(cell)
                self.tracked, self.hidden = self.tracked or part.tracked, self.hidden or part.hidden
                cells.append(" ".join(line.strip() for line in part.lines if line.strip()))
            self.lines.append(" | ".join(cells))


def read_word(raw: bytes) -> WordText:
    """The text of a .docx file, paragraph by paragraph."""
    parts = _Parts(raw, "Word")
    if "word/document.xml" not in parts:
        _broken("Word")
    body = _child(parts.tree("word/document.xml"), "body")
    if body is None:
        _broken("Word")
    reader = _Reader()
    reader.body(body)
    notes = []
    if "word/footnotes.xml" in parts:
        own = [n for n in parts.tree("word/footnotes.xml") if _local(n) == "footnote" and _attribute(n, "type") in (None, "normal")]
        before = len(reader.lines)
        for note in own:
            reader.lines.append("")
            reader.body(note)
        if any(line.strip() for line in reader.lines[before:]):
            notes.append("The footnotes were read too. They stand at the end.")
    if reader.tracked:
        notes.append("The document has tracked changes. It was read as if all of them were accepted.")
    if reader.hidden:
        notes.append("The document has hidden text. It was read too.")
    if "word/comments.xml" in parts and any(_local(c) == "comment" for c in parts.tree("word/comments.xml")):
        notes.append("The comments in the margin were not read.")
    around = [name for name in parts.names(r"word/(?:header|footer)\d*\.xml") if "".join(t.text or "" for t in parts.tree(name).iter() if _local(t) == "t").strip()]
    if around:
        notes.append("Headers and footers were not read.")
    return WordText(re.sub(r"\n{3,}", "\n\n", "\n".join(reader.lines)).strip(), tuple(notes))


# ── Excel ────────────────────────────────────────────────────────────────────────────────────────


def _column(reference: str) -> int:
    number = 0
    for letter in re.match(r"[A-Z]*", reference.upper()).group():  # type: ignore[union-attr]
        number = number * 26 + ord(letter) - 64
    return number - 1


def _number(text: str) -> str:
    """The number a person typed. Excel stores 9500.1 as 9500.100000000000364 and shows the first."""
    try:
        value = Decimal(text)
    except InvalidOperation:
        return text
    for places in (2, 8):
        rounded = round(value, places)
        if abs(value - rounded) <= max(abs(value), Decimal(1)) * Decimal("1e-12"):
            value = rounded
            break
    return format(value, "f")


def _moment(text: str, base: datetime) -> str:
    """A day, a clock time or both, from the days Excel has counted since its beginning."""
    try:
        serial = Decimal(text)
    except InvalidOperation:
        return text
    if not 0 <= serial < 2_958_466:
        return text
    days, fraction = int(serial), serial % 1
    clock = timedelta(seconds=round(float(fraction) * 86_400))
    if days == 0 and fraction:
        return f"{datetime.min + clock:%H:%M:%S}"
    moment = base + timedelta(days=days) + clock
    return f"{moment:%Y-%m-%d %H:%M:%S}" if fraction else f"{moment:%Y-%m-%d}"


def _date_styles(parts: _Parts) -> frozenset[int]:
    """Which cell styles show a number as a date."""
    if "xl/styles.xml" not in parts:
        return frozenset()
    root = parts.tree("xl/styles.xml")
    own = {int(_attribute(f, "numFmtId") or 0): _attribute(f, "formatCode") or "" for f in root.iter() if _local(f) == "numFmt"}
    styles = _child(root, "cellXfs")
    found = set()
    for position, style in enumerate(styles if styles is not None else ()):
        number = int(_attribute(style, "numFmtId") or 0)
        code = _NOT_LETTERS_OF_A_DATE.sub("", own.get(number, "")).lower()
        if number in _BUILT_IN_DATES if number not in own else re.search(r"[ymdhs]", code.replace("general", "")):
            found.add(position)
    return frozenset(found)


def _cells(row: ET.Element, shared: Sequence[str], dates: frozenset[int], base: datetime) -> tuple[str, ...]:
    found: dict[int, str] = {}
    for position, cell in enumerate(c for c in row if _local(c) == "c"):
        reference = _attribute(cell, "r")
        at = _column(reference) if reference else position
        if at >= MAX_COLUMNS:
            continue
        kind, value = _attribute(cell, "t") or "n", _child(cell, "v")
        text = (value.text or "").strip() if value is not None else ""
        if kind == "s":
            text = shared[int(text)] if text.isdigit() and int(text) < len(shared) else ""
        elif kind == "inlineStr":
            text = "".join(t.text or "" for t in cell.iter() if _local(t) == "t")
        elif kind == "n" and text:
            style = _attribute(cell, "s")
            text = _moment(text, base) if style is not None and style.isdigit() and int(style) in dates else _number(text)
        elif kind == "d":
            text = text.replace("T", " ").removesuffix("Z")
        found[at] = " ".join(text.split())
    return tuple(found.get(i, "") for i in range(max(found) + 1)) if found else ()


def read_excel(raw: bytes) -> tuple[Sheet, ...]:
    """Every sheet of an .xlsx file as rows of text."""
    parts = _Parts(raw, "Excel")
    if "xl/workbook.xml" not in parts:
        _broken("Excel")
    book = parts.tree("xl/workbook.xml")
    links: Mapping[str | None, str | None] = {}
    if "xl/_rels/workbook.xml.rels" in parts:
        links = {_attribute(r, "Id"): _attribute(r, "Target") for r in parts.tree("xl/_rels/workbook.xml.rels")}
    settings = _child(book, "workbookPr")
    from_1904 = settings is not None and _attribute(settings, "date1904") in ("1", "true")
    base = datetime(1904, 1, 1) if from_1904 else datetime(1899, 12, 30)
    shared: list[str] = []
    if "xl/sharedStrings.xml" in parts:
        shared = ["".join(t.text or "" for t in _spoken(item)) for item in parts.tree("xl/sharedStrings.xml") if _local(item) == "si"]
    dates = _date_styles(parts)
    sheets = []
    for sheet in (s for s in book.iter() if _local(s) == "sheet"):
        target = (links.get(_attribute(sheet, "id")) or "").lstrip("/")
        name = target if target.startswith("xl/") else f"xl/{target}"
        if name not in parts:
            continue
        data = _child(parts.tree(name), "sheetData")
        rows: dict[int, tuple[str, ...]] = {}
        hidden = 0
        for row in (r for r in (data if data is not None else ()) if _local(r) == "row"):
            number = int(_attribute(row, "r") or max(rows, default=0) + 1)
            rows[number] = _cells(row, shared, dates, base)
            hidden += _attribute(row, "hidden") in ("1", "true") and any(rows[number])
        last = max((n for n, cells in rows.items() if any(cells)), default=0)
        notes = (f"{hidden} hidden row{'s were' if hidden != 1 else ' was'} read too.",) if hidden else ()
        sheets.append(Sheet(_attribute(sheet, "name") or "", tuple(rows.get(n, ()) for n in range(1, last + 1)), notes))
    if not sheets:
        _broken("Excel")
    return tuple(sheets)


def _spoken(item: ET.Element) -> Iterator[ET.Element]:
    """The text of a shared string, without the reading aids that East Asian versions of Excel add."""
    for child in item:
        if _local(child) == "t":
            yield child
        elif _local(child) == "r":
            yield from (t for t in child if _local(t) == "t")
