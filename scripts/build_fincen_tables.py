"""Turn FinCEN's own schema files into the tables ARGUS checks a SAR filing against.

    python scripts/build_fincen_tables.py          write argus_verify/fincen_tables.py
    python scripts/build_fincen_tables.py --check  say whether that file still matches the schema files

ARGUS must run where nothing can be installed or downloaded, so it cannot carry a full XML Schema validator.
FinCEN's SAR schema uses a small part of the language: elements in a fixed order, how often each may stand, and
what a value may look like. This script copies exactly that part. It stops when it meets anything else, so a new
version of the schema can never be read half.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "tests" / "fixtures" / "fincen_schema"
TARGET = ROOT / "argus_verify" / "fincen_tables.py"
SAR = "EFL_SARXBatchSchema.xsd"
CODES = "FinCENReferenceCodes.xsd"
X = "{http://www.w3.org/2001/XMLSchema}"

# An XSD pattern means by \S "none of these four characters". Python means "no white space of any alphabet".
_NOT_SPACE = r"[^ \t\n\r]"
_WHOLE_NUMBERS = {"xsd:int", "xsd:long"}

Value = tuple[str, int | None, str | None, tuple[str, ...]]
Child = tuple[str, str, int, int | None]


class UnknownSchemaPart(Exception):
    """The schema uses something this script does not understand."""


def _tag(node: ET.Element) -> str:
    return node.tag.removeprefix(X)


def _children(node: ET.Element, *known: str) -> list[ET.Element]:
    found = [child for child in node if _tag(child) != "annotation"]
    for child in found:
        if _tag(child) not in known:
            raise UnknownSchemaPart(f"<{_tag(child)}> inside <{_tag(node)} {dict(node.attrib)}>")
    return found


def _only(node: ET.Element, *known: str) -> ET.Element:
    found = _children(node, *known)
    if len(found) != 1:
        raise UnknownSchemaPart(f"<{_tag(node)} {dict(node.attrib)}> holds {len(found)} parts, not one")
    return found[0]


def _value(node: ET.Element) -> Value:
    """What a value may look like: kind, longest length or most digits, pattern, allowed values."""
    rule = _only(node, "restriction")
    longest: int | None = None
    pattern: str | None = None
    allowed: list[str] = []
    for part in _children(rule, "enumeration", "maxLength", "pattern", "totalDigits"):
        content = part.attrib["value"]
        if _tag(part) == "enumeration":
            allowed.append(content)
        elif _tag(part) == "pattern":
            if pattern is not None:
                raise UnknownSchemaPart(f"two patterns in {node.attrib}")
            pattern = content.replace(r"\S", _NOT_SPACE)
        else:
            longest = int(content)
    base = rule.attrib["base"]
    if base != "xsd:string" and base not in _WHOLE_NUMBERS:
        raise UnknownSchemaPart(f"values based on {base}")
    return base.removeprefix("xsd:"), longest, pattern, tuple(allowed)


class _Reader:
    """Walks the schema from the root element and writes down what each element holds."""

    def __init__(self, schema: ET.Element) -> None:
        self.values: dict[str, Value] = {}
        self.contents: dict[str, tuple[Child, ...]] = {}
        self.only_once: list[tuple[str, str, str]] = []
        self.header: list[tuple[str, str]] = []
        self.kinds: dict[str, ET.Element] = {}
        self.elements: dict[str, ET.Element] = {}
        for part in _children(schema, "redefine", "element", "simpleType"):
            if _tag(part) == "redefine":
                for kind in _children(part, "complexType"):
                    self.kinds[kind.attrib["name"]] = kind
            elif _tag(part) == "element":
                self.elements[part.attrib["name"]] = part
            else:
                self.values[part.attrib["name"]] = _value(part)

    def read(self) -> None:
        for name, node in self.elements.items():
            self._element(name, node, name)

    def _sequence(self, node: ET.Element, where: str) -> list[Child]:
        found: list[Child] = []
        for part in _children(node, "element"):
            least = int(part.attrib.get("minOccurs", "1"))
            most_text = part.attrib.get("maxOccurs", "1")
            most = None if most_text == "unbounded" else int(most_text)
            if "ref" in part.attrib:
                name = kind = part.attrib["ref"]
                if name not in self.elements:
                    raise UnknownSchemaPart(f"{where} refers to {name}")
            elif "fixed" in part.attrib:
                name = part.attrib["name"]
                kind = f"{name}Fixed"
                self.values[kind] = ("string", None, None, (part.attrib["fixed"],))
            elif "type" in part.attrib:
                name, kind = part.attrib["name"], part.attrib["type"]
                if kind in self.kinds:
                    self._named_kind(kind)
                elif kind not in self.values:
                    raise UnknownSchemaPart(f"{where}/{name} is of type {kind}")
            else:
                name = part.attrib["name"]
                kind = f"{where}/{name}"
                self._element(kind, part, kind)
            found.append((name, kind, least, most))
        names = [child[0] for child in found]
        if len(set(names)) != len(names):
            raise UnknownSchemaPart(f"{where} lists an element twice")
        return found

    def _attributes(self, parts: list[ET.Element], where: str) -> None:
        if [(p.attrib["name"], p.attrib["type"], p.attrib["use"]) for p in parts] != [("SeqNum", "xsd:long", "required")]:
            raise UnknownSchemaPart(f"{where} has other attributes than SeqNum")

    def _named_kind(self, kind: str) -> None:
        if kind not in self.contents:
            self.contents[kind] = tuple(self._base(kind))

    def _base(self, kind: str) -> list[Child]:
        rule = _only(_only(self.kinds[kind], "complexContent"), "restriction")
        if rule.attrib["base"] != kind:
            raise UnknownSchemaPart(f"{kind} narrows {rule.attrib['base']}")
        sequence, *attributes = _children(rule, "sequence", "attribute")
        self._attributes(attributes, kind)
        return self._sequence(sequence, kind)

    def _element(self, key: str, node: ET.Element, where: str) -> None:
        if key in self.contents:
            return
        body, *rules = _children(node, "complexType", "unique")
        first, *attributes = _children(body, "sequence", "complexContent", "attribute")
        if _tag(first) == "sequence":
            if key != "EFilingBatchXML":
                raise UnknownSchemaPart(f"{where} has no base type")
            self.header = [(a.attrib["name"], a.attrib["type"].removeprefix("xsd:")) for a in attributes]
            if any(a.attrib["use"] != "required" for a in attributes):
                raise UnknownSchemaPart("an attribute of the root is optional")
            self.contents[key] = tuple(self._sequence(first, where))
        else:
            extension = _only(first, "extension")
            self.contents[key] = tuple(
                self._base(extension.attrib["base"]) + self._sequence(_only(extension, "sequence"), where)
            )
        for rule in rules:
            selector, field = _children(rule, "selector", "field")
            chosen, value = selector.attrib["xpath"], field.attrib["xpath"]
            if (chosen, value) == (".//*", "@SeqNum"):
                continue  # one number for each element of the file: the checker always looks at that
            self.only_once.append((key, chosen.removeprefix("fc2:"), value.removeprefix("fc2:")))


def _code_list(codes: ET.Element, name: str) -> dict[str, str]:
    for part in codes.findall(f"{X}simpleType"):
        if part.attrib["name"] == name:
            return {
                entry.attrib["value"]: " ".join((entry.findtext(f".//{X}documentation") or "").split())
                for entry in part.findall(f".//{X}enumeration")
            }
    raise UnknownSchemaPart(f"no list {name}")


def _named(reader: _Reader, values: str, names: dict[str, str]) -> dict[str, str]:
    """The codes a SAR may use, each with FinCEN's own name for it.

    The SAR schema allows a few codes that FinCEN's list of codes leaves out. All of them end in 999, and the filing
    guide (version 1.6, section 4.7.1) calls every such code "Other".
    """
    found: dict[str, str] = {}
    for code in sorted(reader.values[values][3], key=int):
        if code not in names and not code.endswith("999"):
            raise UnknownSchemaPart(f"{values} allows {code}, which FinCEN's list of codes does not name")
        found[code] = names.get(code, "Other")
    return found


def _literal(value: object) -> str:
    """One value as Python, on one line, in the project's style of quotes."""
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, tuple):
        return f"({', '.join(map(_literal, value))}{',' if len(value) == 1 else ''})"
    return repr(value)


def _written(content: object) -> str:
    """A table as Python with one entry on each line, so that a person can compare it with FinCEN's guide."""
    if isinstance(content, frozenset):
        rows = textwrap.wrap(" ".join(sorted(content)), 108)
        return "frozenset(\n    (\n" + "\n".join(f'        "{row} "' for row in rows) + "\n    ).split()\n)"
    if isinstance(content, dict):
        rows = [
            f"    {_literal(key)}: (\n" + "".join(f"        {_literal(part)},\n" for part in value) + "    ),"
            if isinstance(value, tuple) and value and isinstance(value[0], tuple)
            else f"    {_literal(key)}: {_literal(value)},"
            for key, value in content.items()
        ]
        return "{\n" + "\n".join(rows) + "\n}"
    assert isinstance(content, tuple)
    return "(\n" + "\n".join(f"    {_literal(part)}," for part in content) + "\n)"


def build() -> str:
    reader = _Reader(ET.parse(SCHEMAS / SAR).getroot())
    reader.read()
    codes = ET.parse(SCHEMAS / CODES).getroot()
    countries = frozenset(_code_list(codes, "CountryCodeISOSimpleType"))
    states = frozenset(_code_list(codes, "StateCodeISOSimpleType")) - {"XX"}  # XX stands for "unknown"
    tables: list[tuple[str, str, object]] = [
        (
            "SOURCES: tuple[tuple[str, str], ...]",
            "The schema files these tables come from, and the SHA-256 of each.",
            tuple((name, hashlib.sha256((SCHEMAS / name).read_bytes()).hexdigest()) for name in (SAR, CODES)),
        ),
        (
            "VALUES: dict[str, tuple[str, int | None, str | None, tuple[str, ...]]]",
            "What a value may look like: its kind, its longest length or most digits, its pattern, the allowed values.",
            reader.values,
        ),
        (
            "CONTENTS: dict[str, tuple[tuple[str, str, int, int | None], ...]]",
            "What an element holds, in the order the schema demands: name, kind, least and most times (None: no limit).",
            reader.contents,
        ),
        (
            "HEADER: tuple[tuple[str, str], ...]",
            "The attributes the first element must carry.",
            tuple(reader.header),
        ),
        (
            "ONLY_ONCE: tuple[tuple[str, str, str], ...]",
            "Inside the first element, no two of the second may have the same value in the third.",
            tuple(reader.only_once),
        ),
        ("COUNTRIES: frozenset[str]", "Country codes FinCEN knows.", countries),
        ("STATES: frozenset[str]", "Codes of states, territories and provinces FinCEN knows. Mexican ones have three letters.", states),
        (
            "ACTIVITY_TYPES: dict[str, str]",
            "Items 32 to 42 of the SAR.",
            _named(reader, "ValidateSuspiciousActivityTypeID", _code_list(codes, "SuspiciousActivityCodeSimpleType")),
        ),
        (
            "ACTIVITY_SUBTYPES: dict[str, str]",
            "The boxes under items 32 to 42 of the SAR.",
            _named(
                reader, "ValidateSuspiciousActivitySubtypeID", _code_list(codes, "SuspiciousActivitySubtypeCodeSimpleType")
            ),
        ),
        (
            "REGULATORS: dict[str, str]",
            "Items 52 and 75 of the SAR: the primary federal regulator.",
            _named(reader, "ValidateFederalRegulatorCodeType", _code_list(codes, "FederalRegulatorCodeSimpleType")),
        ),
        (
            "INSTITUTION_TYPES: dict[str, str]",
            "Items 51 and 79 of the SAR: the type of financial institution.",
            _named(reader, "ValidateOrganizationCodeType", _code_list(codes, "OrganizationCodeSimpleType")),
        ),
        (
            "INSTITUTION_SUBTYPES: dict[str, str]",
            "Items 53, 54 and 80 of the SAR: the type of casino, or of securities and futures firm.",
            _named(
                reader, "ValidateOrganizationSubtypeCodeType", _code_list(codes, "OrganizationSubtypeCodeSimpleType")
            ),
        ),
        (
            "CYBER_INDICATORS: dict[str, str]",
            "Item 44 of the SAR.",
            _named(reader, "ValidateCyberEventIndicatorsTypeCode", _code_list(codes, "CyberEventIndicatorsCodeSimpleType")),
        ),
    ]
    lines = [
        '"""FinCEN\'s rules for the shape of a SAR filing, copied from FinCEN\'s own schema files.',
        "",
        "Written by scripts/build_fincen_tables.py. Change that script, not this file.",
        '"""',
        "from __future__ import annotations",
        "",
    ]
    for declaration, meaning, content in tables:
        lines += [f"# {meaning}", f"{declaration} = {_written(content)}", ""]
    return "\n".join(lines).rstrip("\n") + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--check", action="store_true", help="change nothing; fail when the tables are out of date")
    wanted = build()
    if parser.parse_args().check:
        current = TARGET.read_text(encoding="utf-8") if TARGET.is_file() else ""
        same = current == wanted
        print(f"{TARGET.name}: {'matches' if same else 'DOES NOT MATCH'} FinCEN's schema files")
        return 0 if same else 1
    TARGET.write_text(wanted, encoding="utf-8", newline="\n")
    print(f"wrote {TARGET.relative_to(ROOT).as_posix()} ({len(wanted.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
