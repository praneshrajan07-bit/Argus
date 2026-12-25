"""Does a SAR filing have the shape FinCEN's schema demands?

FinCEN refuses a file that breaks its schema, so ARGUS has to know before the bank sends it. A full XML Schema
validator is a large extra program that many banks may not install. This module does the same work with Python alone,
from tables copied out of FinCEN's own files (`fincen_tables`). `tests/test_fincen_schema.py` compares it with a full
validator on good files and on hundreds of broken ones.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .fincen_tables import CONTENTS, HEADER, ONLY_ONCE, VALUES

FINCEN_NS = "www.fincen.gov/base"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
ROOT = "EFilingBatchXML"

_SPACE = " \t\n\r"
_WHOLE = re.compile(r"[+-]?[0-9]+")
_DECIMAL = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")
_LIMITS = {"int": 2**31, "long": 2**63}
_ALLOWED_ANYWHERE = {f"{{{XSI_NS}}}schemaLocation"}
_LONGEST_SHOWN = 40


def local_name(tag: str) -> str | None:
    """The name of one of FinCEN's elements without its namespace, or None for anything else."""
    prefix = f"{{{FINCEN_NS}}}"
    return tag[len(prefix) :] if isinstance(tag, str) and tag.startswith(prefix) else None


def _shown(value: str) -> str:
    return repr(value if len(value) <= _LONGEST_SHOWN else value[:_LONGEST_SHOWN] + "…")


def _number(kind: str, text: str) -> int | None:
    """The whole number a value stands for, or None when it is not one."""
    clean = text.strip(_SPACE)
    if not _WHOLE.fullmatch(clean) or len(clean) > 40:
        return None
    number = int(clean)
    return number if -_LIMITS[kind] <= number < _LIMITS[kind] else None


def value_error(kind: str, text: str) -> str | None:
    """What is wrong with one value, in a few words, or None."""
    base, longest, pattern, allowed = VALUES[kind]
    if base == "string":
        if allowed and text not in allowed:
            return f"{_shown(text)} is not one of the values FinCEN allows"
        if longest is not None and len(text) > longest:
            return f"has {len(text)} characters, FinCEN takes at most {longest}"
        if pattern is not None and not re.fullmatch(pattern, text):
            return f"{_shown(text)} is not written the way FinCEN asks"
        return None
    number = _number(base, text)
    if number is None:
        return f"{_shown(text)} is not a whole number"
    if allowed and number not in {int(value) for value in allowed}:
        return f"{_shown(text)} is not one of the values FinCEN allows"
    if longest is not None and len(str(abs(number))) > longest:
        return f"has more than {longest} digits"
    return None


class _Check:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.numbers: set[int] = set()

    def say(self, where: str, what: str) -> None:
        self.errors.append(f"{where}: {what}")

    def header(self, root: ET.Element) -> None:
        known = dict(HEADER)
        for name in root.attrib:
            if name not in known and name not in _ALLOWED_ANYWHERE:
                self.say(ROOT, f"the attribute {name} does not belong here")
        for name, kind in HEADER:
            text = root.attrib.get(name)
            if text is None:
                self.say(ROOT, f"the attribute {name} is missing")
            elif kind == "decimal":
                if not _DECIMAL.fullmatch(text.strip(_SPACE)):
                    self.say(ROOT, f"the attribute {name} is {_shown(text)}, not a number")
            elif _number(kind, text) is None:
                self.say(ROOT, f"the attribute {name} is {_shown(text)}, not a whole number")

    def sequence_number(self, node: ET.Element, where: str) -> None:
        for name in node.attrib:
            if name != "SeqNum" and name not in _ALLOWED_ANYWHERE:
                self.say(where, f"the attribute {name} does not belong here")
        text = node.attrib.get("SeqNum")
        if text is None:
            self.say(where, "the attribute SeqNum is missing")
            return
        number = _number("long", text)
        if number is None:
            self.say(where, f"SeqNum is {_shown(text)}, not a whole number")
        elif number in self.numbers:
            self.say(where, f"Duplicate @SeqNum={number}: a number may stand only once in the file")
        else:
            self.numbers.add(number)

    def value(self, node: ET.Element, kind: str, where: str) -> None:
        for name in node.attrib:
            if name not in _ALLOWED_ANYWHERE:
                self.say(where, f"the attribute {name.rsplit('}', 1)[-1]} does not belong here")
        if len(node):
            self.say(where, "holds other elements, not a value")
            return
        wrong = value_error(kind, node.text or "")
        if wrong:
            self.say(where, wrong)

    def contents(self, node: ET.Element, kind: str, where: str) -> None:
        parts = CONTENTS[kind]
        place = {part[0]: index for index, part in enumerate(parts)}
        seen = dict.fromkeys(place, 0)
        reached = 0
        if (node.text or "").strip(_SPACE) or any((child.tail or "").strip(_SPACE) for child in node):
            self.say(where, "holds loose text between its elements")
        for child in node:
            name = local_name(child.tag)
            if name is None or name not in place:
                self.say(where, f"{child.tag.rsplit('}', 1)[-1]} does not belong here")
                continue
            seen[name] += 1
            index = place[name]
            if index < reached:
                self.say(where, f"{name} stands after {parts[reached][0]}, FinCEN wants it before (XSD sequence)")
            reached = max(reached, index)
            below = parts[index][1]
            path = f"{where}/{name}" + (f"[{seen[name]}]" if parts[index][3] != 1 else "")
            if below in CONTENTS:
                self.sequence_number(child, path)
                self.contents(child, below, path)
            else:
                self.value(child, below, path)
        for name, _, least, most in parts:
            if seen[name] < least:
                self.say(where, f"{name} is missing" if least == 1 else f"{name} stands {seen[name]} times, not {least} or more")
            elif most is not None and seen[name] > most:
                self.say(where, f"{name} stands {seen[name]} times, FinCEN takes at most {most}")
        for parent, group, field in ONLY_ONCE:
            if parent == kind:
                self.no_repeats(node, group, field, where)

    def no_repeats(self, node: ET.Element, group: str, field: str, where: str) -> None:
        used: set[int | str] = set()
        for member in node.findall(f"{{{FINCEN_NS}}}{group}"):
            for entry in member.findall(f"{{{FINCEN_NS}}}{field}"):
                text = (entry.text or "").strip(_SPACE)
                value: int | str = int(text) if _WHOLE.fullmatch(text) and len(text) <= 40 else text
                if value in used:
                    self.say(where, f"duplicate {group}: {field} {_shown(text)} stands twice")
                used.add(value)


def schema_errors(root: ET.Element) -> list[str]:
    """Every place where the file breaks FinCEN's schema for SAR filings, in the order of the file."""
    if local_name(root.tag) != ROOT:
        return [f"the first element is {root.tag.rsplit('}', 1)[-1]}, not {ROOT}"]
    check = _Check()
    check.header(root)
    check.contents(root, ROOT, ROOT)
    return check.errors
