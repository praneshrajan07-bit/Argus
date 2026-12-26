"""Word and Excel files as Office writes them, built by hand so that every part of them can be tested."""
from __future__ import annotations

import io
import zipfile
from collections.abc import Mapping, Sequence
from datetime import date
from xml.sax.saxutils import escape

_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"'
_S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


def zipped(parts: Mapping[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _HEAD + "<Types/>")
        for name, text in parts.items():
            z.writestr(name, text)
    return out.getvalue()


def run(text: str, look: str = "") -> str:
    return f'<w:r w:rsidR="00A1"><w:rPr>{look}<w:sz w:val="22"/></w:rPr><w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


def paragraph(*runs: str, look: str = "") -> str:
    return f'<w:p w:rsidR="00A1"><w:pPr>{look}</w:pPr><w:proofErr w:type="spellStart"/>' + "".join(runs) + '<w:bookmarkStart w:id="0" w:name="_GoBack"/></w:p>'


def word(*blocks: str, **more: str) -> bytes:
    """A .docx whose body is `blocks`. `more` adds parts: `footnotes`, `comments`, `header1`."""
    parts = {"word/document.xml": f"{_HEAD}<w:document {_W}><w:body>" + "".join(blocks) + '<w:sectPr><w:pgSz w:w="12240"/></w:sectPr></w:body></w:document>'}
    for name, inside in more.items():
        kind = name.rstrip("0123456789")
        parts[f"word/{name}.xml"] = f"{_HEAD}<w:{kind} {_W}>{inside}</w:{kind}>"
    return zipped(parts)


def word_of(text: str) -> bytes:
    """The paragraphs of a text, each split into runs in the middle of words, as Word does after editing."""
    return word(*(paragraph(*(run(line[i : i + 11]) for i in range(0, len(line), 11))) for line in text.split("\n")))


def excel(sheets: Mapping[str, Sequence[Sequence[object]]], *, hidden: frozenset[int] = frozenset(), from_1904: bool = False) -> bytes:
    """An .xlsx. Text goes into the shared strings, a `date` becomes a counted day with a date style, a number stays a number."""
    shared: list[str] = []
    parts: dict[str, str] = {}
    base = date(1904, 1, 1) if from_1904 else date(1899, 12, 30)
    for number, rows in enumerate(sheets.values(), 1):
        lines = []
        for at, row in enumerate(rows, 1):
            cells = []
            for place, value in enumerate(row):
                name = f"{chr(65 + place)}{at}"
                if value is None or value == "":
                    continue
                if isinstance(value, date):
                    cells.append(f'<c r="{name}" s="1"><v>{(value - base).days}</v></c>')
                elif isinstance(value, float | int):
                    cells.append(f'<c r="{name}" s="2"><v>{value!r}</v></c>')
                else:
                    shared.append(str(value))
                    cells.append(f'<c r="{name}" t="s"><v>{len(shared) - 1}</v></c>')
            if cells:
                unseen = ' hidden="1"' if at in hidden else ""
                lines.append(f'<row r="{at}" spans="1:9"{unseen}>' + "".join(cells) + "</row>")
        parts[f"xl/worksheets/sheet{number}.xml"] = f"{_HEAD}<worksheet {_S}><sheetData>" + "".join(lines) + "</sheetData></worksheet>"
    names = "".join(f'<sheet name="{escape(n)}" sheetId="{i}" r:id="rId{i}"/>' for i, n in enumerate(sheets, 1))
    counted_from = ' date1904="1"' if from_1904 else ""
    parts["xl/workbook.xml"] = f"{_HEAD}<workbook {_S}><workbookPr{counted_from}/><sheets>{names}</sheets></workbook>"
    links = "".join(f'<Relationship Id="rId{i}" Type="t" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(sheets) + 1))
    parts["xl/_rels/workbook.xml.rels"] = f'{_HEAD}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{links}</Relationships>'
    strings = "".join(f"<si><t>{escape(s)}</t></si>" for s in shared)
    parts["xl/sharedStrings.xml"] = f"{_HEAD}<sst {_S}>{strings}</sst>"
    parts["xl/styles.xml"] = f'{_HEAD}<styleSheet {_S}><numFmts count="2"><numFmt numFmtId="164" formatCode="mm/dd/yyyy"/><numFmt numFmtId="165" formatCode="&quot;USD&quot; #,##0.00_);[Red]\\(#,##0.00\\)"/></numFmts><cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="165"/></cellXfs></styleSheet>'
    return zipped(parts)
