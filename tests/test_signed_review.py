"""Signing: nothing open can be signed, nothing sealed can be changed unnoticed, and a filing is ready only when it is."""
from __future__ import annotations

import base64
import json
import random
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import pytest

from argus_verify.adapters.statement import read_statement
from argus_verify.cli import main
from argus_verify.fincen_schema import schema_errors
from argus_verify.fincen_xml import sample_filing_details
from argus_verify.report_check import check_report
from argus_verify.report_session import ReportSession, what_was_changed
from argus_verify.signed_review import ReviewError, Settled, open_review, review_sheet, seal_code, what_is_open

from .fincen_validator import official_errors

EXAMPLE = Path(__file__).parents[1] / "web" / "example"
PERSON: dict[str, Any] = {
    "last_name": "Smith", "first_name": "John", "middle_name": "Michael", "address": {"street": "123 Main Street", "city": "Anytown", "state": "CA", "postal_code": "90001", "country": "US"},
    "unknown": ["taxpayer_number", "document", "birth_date", "sex"],
}


class _Tab:
    """What the page does: messages in, answers out."""

    def __init__(self) -> None:
        self.session = ReportSession()
        self.text = (EXAMPLE / "report.txt").read_text(encoding="utf-8").strip()

    def ask(self, **message: Any) -> dict[str, Any]:
        answer = json.loads(self.session.handle(json.dumps(message)))
        assert isinstance(answer, dict)
        return answer

    def open(self, raw: bytes, **told: Any) -> dict[str, Any]:
        return self.ask(do="open_records", file=base64.b64encode(raw).decode(), told=told)

    def answers(self, evidence: str = "Case file 12, page 3") -> dict[int, dict[str, str]]:
        statements = self.ask(do="check", text=self.text)["check"]["statements"]
        return {s["number"]: {"by": "Ann Poe", "evidence": evidence} for s in statements if s["status"] in ("NEEDS_A_PERSON", "CONTRADICTS")}

    def seal(self, **changes: Any) -> dict[str, Any]:
        return self.ask(**{"do": "seal", "text": self.text, "settled": self.answers(), "signed_by": "Ann Poe", "role": "BSA officer", "report_name": "report.txt", "records_name": "statement.csv", **changes})


@pytest.fixture
def tab() -> _Tab:
    made = _Tab()
    assert made.open((EXAMPLE / "statement.csv").read_bytes())["ok"]
    return made


def test_an_open_statement_blocks_signing(tab: _Tab) -> None:
    answers = tab.answers()
    for number in answers:
        without = tab.seal(settled={n: a for n, a in answers.items() if n != number})
        assert not without["ok"] and f"Statement {number} " in without["problem"]
    assert "Statement 2 needs a name" in tab.seal(settled={**answers, 2: {"by": "Ann Poe", "evidence": "File"}})["problem"]
    assert "Statement 2 needs a name" in tab.seal(settled={**answers, 2: {"by": "  ", "evidence": "Case file 12"}})["problem"]
    assert "Nobody has signed" in tab.seal(signed_by=" ")["problem"]
    assert tab.seal()["ok"]


def test_a_report_nobody_compared_cannot_be_signed(tab: _Tab) -> None:
    answers = tab.answers()
    tab.ask(do="forget_records")
    assert "not compared with any records" in tab.seal(settled=answers)["problem"]


def test_a_changed_byte_is_noticed_wherever_it_is(tab: _Tab) -> None:
    raw = str(tab.seal()["sealed"]).encode("utf-8")
    assert open_review(raw)["signed_by"]["name"] == "Ann Poe"
    places = random.Random(7)
    for position in {0, len(raw) - 1, *places.sample(range(len(raw)), 250)}:
        changed = bytearray(raw)
        changed[position] ^= places.choice((1, 2, 4, 8, 16, 32))
        with pytest.raises(ReviewError):
            open_review(bytes(changed))
    for changed_length in (raw + b" ", raw[:-1], raw.replace(b"\n", b"\r\n")):
        with pytest.raises(ReviewError, match="changed after it was sealed"):
            open_review(changed_length)
    with pytest.raises(ReviewError, match="not a sealed review"):
        open_review(b'{"a":1}')


def test_a_file_sealed_again_has_another_code(tab: _Tab) -> None:
    """Whoever changes the text can seal it again. The code on the signed sheet is then not the one of that file."""
    first = tab.seal()
    second = tab.seal(settled=tab.answers("Another place, page 9"))
    assert first["ok"] and second["ok"] and first["code"] != second["code"]
    assert first["code"] in first["sheet"] and seal_code(first["sealed"].encode()) == first["code"]


def test_the_sheet_says_what_a_person_took_on(tab: _Tab) -> None:
    tab.text += "\nMr. Smith said <b>the cash</b> came from \"side jobs\"."
    sealed = tab.seal()
    sheet = review_sheet(sealed["sealed"].encode("utf-8"))
    assert "3 do not match the records and were signed for all the same" in sheet
    assert "Case file 12, page 3" in sheet and "Ann Poe, BSA officer" in sheet
    assert "<b>the cash</b>" not in sheet and "&lt;b&gt;the cash&lt;/b&gt;" in sheet  # the report's words are never taken for markup


def _file(tab: _Tab, bank: dict[str, Any], subject: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return tab.ask(**{"do": "file", "sealed": tab.seal()["sealed"], "bank": bank, "subject": subject, "subject_name": "John Michael Smith", "account_number": "XXXX5678",
                      "kinds": ["STRUCTURING"], "amount": "263,450", "first": "2024-02-01", "last": "2024-04-30", **changes})


def test_a_filing_is_ready_only_when_nothing_is_missing(tab: _Tab) -> None:
    bank = sample_filing_details("Example Community Bank", "X")
    del bank["subjects"]
    whole = _file(tab, bank, PERSON)
    assert (whole["ready"], whole["missing"], whole["rounded"]) == (True, [], "263450")
    raw = whole["xml"].encode("utf-8")
    assert official_errors(raw) == [] and schema_errors(ET.fromstring(raw)) == []
    assert "Mr. Smith made 27 cash deposits" in whole["xml"]
    for gone in ("filing_institution_tin", "filing_institution_address", "contact_office_phone", "filing_institution_regulator"):
        draft = _file(tab, {k: v for k, v in bank.items() if k != gone}, PERSON)
        assert not draft["ready"] and draft["missing"], gone
    assert not _file(tab, bank, {**PERSON, "unknown": []})["ready"]


@pytest.mark.parametrize(("changes", "says"), [
    ({"amount": "about 5"}, "amount as a number"), ({"amount": "-5"}, "more than zero"), ({"first": "2024-05-01"}, "must not be after"), ({"account_number": "#"}, "number of the account"),
    ({"subject_name": ""}, "whom the report is about"), ({"first": "2019-01-01", "last": "2019-02-01"}, "no transaction between"), ({"sealed": "{}"}, "not a sealed review"),
])
def test_what_a_filing_lacks_is_said_in_plain_words(tab: _Tab, changes: dict[str, Any], says: str) -> None:
    answer = _file(tab, {}, PERSON, **changes)
    assert not answer["ok"] and says in answer["problem"]


def test_a_filing_never_names_somebody_else(tab: _Tab) -> None:
    answer = _file(tab, {}, {**PERSON, "last_name": "Miller"})
    assert not answer["ok"] and "somebody else" in answer["problem"]


# ── The session behind the page ──────────────────────────────────────────────────────────────────


def test_a_file_that_can_be_read_in_two_ways_comes_back_as_a_question() -> None:
    tab = _Tab()
    raw = b"Date,Description,Amount\n06/03/2003,CASH DEPOSIT,9800.00\n06/04/2003,CASH DEPOSIT,9800.00\n"
    asked = tab.open(raw)
    assert "mean June 3 or March 6" in asked["question"]
    shown = tab.open(raw, **asked["answers"][1]["told"])["records"]
    assert [r["date"] for r in shown["rows"]] == ["2003-03-06", "2003-04-06"] and shown["holder"] == ""
    named = tab.open(raw, dates="month-first", holder="Doe's Auto Sales")["records"]
    assert (named["holder"], named["rows"][0]["in"], named["count"]) == ("Doe's Auto Sales", "9800", 2)


def test_troubles_are_sentences() -> None:
    tab = _Tab()
    assert "empty" in tab.open(b"")["problem"]
    assert "did not arrive whole" in tab.ask(do="open_report", file="***")["problem"]
    assert "PDF" in tab.ask(do="open_report", file=base64.b64encode(b"%PDF-1.7").decode())["problem"]
    assert "longer than" in tab.ask(do="check", text="x" * 500_000)["problem"]
    assert tab.ask(do="check", text="  ") == {"ok": True, "check": None}
    assert "no report to sign" in tab.ask(do="seal", text=" ")["problem"]
    assert "no records to file from" in tab.ask(do="file", sealed="")["problem"]
    assert tab.ask(do="open_report", file=base64.b64encode("Ünï".encode()).decode())["text"] == "Ünï"


def test_the_example_on_the_page_is_what_the_engine_says_today() -> None:
    held = json.loads((EXAMPLE.parent / "src" / "check" / "example.json").read_text(encoding="utf-8"))
    tab = _Tab()
    assert held["text"] == tab.text and held["statement"] == (EXAMPLE / "statement.csv").read_text(encoding="utf-8")
    assert held["records"] == tab.open((EXAMPLE / "statement.csv").read_bytes())["records"]
    assert held["check"] == tab.ask(do="check", text=tab.text)["check"]


def test_the_command_line_knows_a_sealed_file(tab: _Tab, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sealed = tab.seal()
    file = tmp_path / "report.sealed.json"
    file.write_bytes(sealed["sealed"].encode("utf-8"))
    assert main(["verify", str(file)]) == 0
    said = capsys.readouterr().out
    assert "by Ann Poe, BSA officer" in said and sealed["code"] in said and "3 of them against the records" in " ".join(said.split())
    assert main(["verify", str(file), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["seal_code"] == sealed["code"]
    file.write_bytes(file.read_bytes().replace(b"263,450", b"263,451"))
    assert main(["verify", str(file)]) == 1
    assert "changed after it was sealed" in capsys.readouterr().out
    assert main(["verify", str(tmp_path / "none.sealed.json")]) == 2


def test_what_was_changed_since_the_report_was_opened() -> None:
    before = "On June 9 $9,300 was deposited. Seven cash deposits were made. The end."
    assert what_was_changed(before, before) == []
    assert what_was_changed(before, before.replace(" ", "\n")) == []  # only the words count
    assert what_was_changed(before, before.replace("9,300", "9,800").replace("Seven", "Six")) == [{"was": "$9,300", "now": "$9,800"}, {"was": "Seven", "now": "Six"}]
    assert what_was_changed(before, before.replace(" The end.", "")) == [{"was": "The end.", "now": ""}]
    assert what_was_changed("", "New words.") == [{"was": "", "now": "New words."}]
    other = what_was_changed("old " * 3_000, "new " * 3_000)
    assert len(other) == 1 and other[0]["now"].endswith("... (3000 words)")


def test_the_changes_are_sealed_and_printed() -> None:
    session = ReportSession()
    raw = Path("tests/fixtures/newcomer/statement.csv").read_bytes()
    json.loads(session.handle(json.dumps({"do": "open_records", "file": base64.b64encode(raw).decode()})))
    opened = "In total, seven cash deposits were made in June 2003."
    text = opened.replace("seven", "six")
    checked = json.loads(session.handle(json.dumps({"do": "check", "text": text, "opened": opened})))
    assert checked["changes"] == [{"was": "seven", "now": "six"}]
    assert checked["check"]["verdict"] == "MATCHES"
    sealed = json.loads(session.handle(json.dumps({"do": "seal", "text": text, "opened": opened, "settled": {}, "signed_by": "Ann <b>Poe</b>", "report_name": "report.txt", "records_name": "statement.csv"})))
    assert open_review(sealed["sealed"].encode())["report"]["changes"] == [{"was": "seven", "now": "six"}]
    assert "Changed since the report was opened" in sealed["sheet"] and "<td>seven</td><td>six</td>" in sealed["sheet"]
    same = json.loads(session.handle(json.dumps({"do": "seal", "text": text, "settled": {}, "signed_by": "Ann Poe"})))
    assert "Changed since" not in same["sheet"]


@pytest.mark.parametrize("evidence", ["nothing", " Nothing. ", "unknown", "don't know", "n/a", "?????", "xxxxxx", "-----", "To follow"])
def test_no_place_is_no_evidence(evidence: str) -> None:
    check = check_report("The customer is a student.", read_statement(Path("tests/fixtures/newcomer/statement.csv")).ledger)
    assert what_is_open(check, {1: Settled("Ann Poe", evidence)}) == ["Statement 1 needs a name and where the evidence is."]
    assert what_is_open(check, {1: Settled("Ann Poe", "Nothing on file: call note of June 14")}) == []
