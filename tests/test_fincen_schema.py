"""ARGUS's own check of FinCEN's schema, against a full XML Schema validator."""
from __future__ import annotations

import copy
import hashlib
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path

import pytest

from argus_verify.fincen_schema import FINCEN_NS, schema_errors
from argus_verify.fincen_tables import ACTIVITY_SUBTYPES, ACTIVITY_TYPES, CONTENTS, COUNTRIES, SOURCES, STATES, VALUES

from .fincen_validator import SCHEMAS, official_errors

SAMPLE = SCHEMAS / "sample_batch.xml"
ROOT = Path(__file__).resolve().parents[1]

# Values that sit on the edge of some rule. Each goes into every field of the sample filing.
EDGE_VALUES = (
    "", " ", "Y", "N", "y", "Y ", "0", "1", "01", "+1", "-1", " 1", "1.5", "7", "41", "99", "999", "0999", "1999", "35",
    "20260229", "20261301", "19000101", "18991231", "20260100", "00000000", "23:59:59", "24:00:00", "9:05:00",
    "a", "a b", "a  b", " a", "a ", "a\tb", "a\nb", "a\u00a0b", "\u00a0", "é", "\U0001f600" * 2,
    "12345678901234", "123456789012345", "99999999999999999999", "x" * 6, "x" * 7, "x" * 9, "x" * 10, "x" * 15, "x" * 16,
    "x" * 17, "x" * 25, "x" * 26, "x" * 35, "x" * 36, "x" * 39, "x" * 40, "x" * 41, "x" * 50, "x" * 51, "x" * 100, "x" * 101,
    "x" * 150, "x" * 151, "x" * 517, "x" * 518, "x" * 4000, "x" * 4001,
)


def _variants(root: ET.Element) -> Iterator[str]:
    """Change one thing in the file, say what it was, and put it back: every element in turn, every kind of change."""
    parents = {child: parent for parent in root.iter() for child in parent}
    for node in list(root.iter()):
        name = node.tag.rsplit("}", 1)[-1]
        text, tail, tag = node.text, node.tail, node.tag
        if not len(node):
            for value in EDGE_VALUES:
                node.text = value
                yield f"{name} = {value[:20]!r} ({len(value)})"
            node.text = text
        node.attrib["Extra"] = "1"
        yield f"{name} with an unknown attribute"
        del node.attrib["Extra"]
        stranger = ET.SubElement(node, f"{{{FINCEN_NS}}}FilingDateText")
        stranger.text = "20260101"
        yield f"{name} with a foreign element inside"
        node.remove(stranger)
        for attribute in dict.fromkeys(("SeqNum", *node.attrib)):
            before = dict(node.attrib)
            number: str | None
            for number in (None, "", "1", "01", "+7", "-3", "0", "1.5", "abc", " 5 ", "9223372036854775807", "9223372036854775808"):
                node.attrib.pop(attribute, None)
                if number is not None:
                    node.attrib[attribute] = number
                yield f"{name} with {attribute} = {number!r}"
            node.attrib.clear()
            node.attrib.update(before)
        node.tag = f"{{{FINCEN_NS}}}Invented"
        yield f"{name} under another name"
        node.tag = name
        yield f"{name} without FinCEN's namespace"
        node.tag = tag
        parent = parents.get(node)
        if parent is None:
            continue
        place = list(parent).index(node)
        node.tail = "loose text"
        yield f"loose text after {name}"
        node.tail = tail
        parent.remove(node)
        yield f"without {name}"
        if place < len(parent):
            parent.insert(place + 1, node)
            yield f"{name} after its neighbour"
            parent.remove(node)
        parent.insert(place, node)
        twin = copy.deepcopy(node)
        parent.insert(place, twin)
        yield f"{name} twice, with the same SeqNum"
        for offset, part in enumerate(twin.iter()):
            if "SeqNum" in part.attrib:
                part.attrib["SeqNum"] = str(900_000 + offset)
        yield f"{name} twice, with a new SeqNum"
        parent.remove(twin)


def test_the_tables_come_from_fincens_own_files() -> None:
    """The generated tables match the schema files, and the schema files match their published checksums."""
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / "scripts" / "build_fincen_tables.py"), "--check"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    lines = (SCHEMAS / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    listed = {name: digest for digest, name in (line.split("  ", 1) for line in lines if line)}
    for name, digest in listed.items():
        assert hashlib.sha256((SCHEMAS / name).read_bytes()).hexdigest() == digest, name
    assert all(listed[name] == digest for name, digest in SOURCES)
    assert len(COUNTRIES) == 249 and len(STATES) == 105 and len(ACTIVITY_TYPES) == 11 and len(ACTIVITY_SUBTYPES) == 90  # counted in the guide, section 4.7.1
    assert all(kind in VALUES or kind in CONTENTS for parts in CONTENTS.values() for _, kind, _, _ in parts)


def test_the_sample_filing_passes_both_checks() -> None:
    xml = SAMPLE.read_bytes()
    assert official_errors(xml) == []
    assert schema_errors(ET.fromstring(xml)) == []


def _stricter_on_purpose(change: str) -> bool:
    """The only two places where ARGUS refuses what the validator accepts.

    An empty FormTypeCode: a schema lets an empty element stand for its fixed value, but FinCEN's guide (section 4.2)
    rejects the batch when "the value is null". A value that starts with a space: the notes at the top of FinCEN's
    schema say its pattern is there "to ensure the value does not contain leading/trailing spaces", and libxml2 reads
    that pattern wrongly, because of the empty alternative at its end.
    """
    return change.startswith("FormTypeCode = ''") or " = ' " in change


def test_argus_never_accepts_what_a_full_validator_refuses() -> None:
    """Thousands of small changes to a good filing. The two checks must agree, with the two exceptions above."""
    root = ET.fromstring(SAMPLE.read_bytes())
    untouched = ET.tostring(root)
    good = broken = stricter = 0
    for change in _variants(root):
        official = official_errors(ET.tostring(root, encoding="utf-8"))
        own = schema_errors(root)
        assert own or not official, f"{change}: the validator says {official[:2]}, ARGUS says nothing"
        if own and not official:
            assert _stricter_on_purpose(change), f"{change}: ARGUS says {own[:2]}, the validator says nothing"
            stricter += 1
        good, broken = good + (not own), broken + bool(own)
    assert ET.tostring(root) == untouched
    assert good > 2500 and broken > 8000 and 0 < stricter < 200, (good, broken, stricter)


@pytest.mark.parametrize("text", ["<a/>", '<x:EFilingBatchXML xmlns:x="www.fincen.gov/other"/>', "<EFilingBatchXML/>"])
def test_another_first_element_is_refused(text: str) -> None:
    assert schema_errors(ET.fromstring(text)) and official_errors(text.encode())
