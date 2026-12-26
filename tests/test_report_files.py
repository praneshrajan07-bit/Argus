"""The one door to the report check: files as people have them, one plain question, and an answer in plain words."""
from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import re
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger
from argus_verify.mcp_server import ArgusMCPServer
from argus_verify.office_files import OfficeFileError, read_excel, read_word
from argus_verify.report_command import run
from argus_verify.report_files import (
    REQUEST_SCHEMA,
    ReportFileError,
    StatementQuestion,
    check_report,
    check_request,
    read_records,
    read_report,
)
from argus_verify.server import CheckReportRequest, create_sidecar_app
from tests.office_samples import excel, paragraph, word, word_of, zipped
from tests.office_samples import run as words

NEWCOMER = Path(__file__).parent / "fixtures" / "newcomer"
REPORT, STATEMENT = NEWCOMER / "report.txt", NEWCOMER / "statement.csv"
WRONG = ["$9,300", "06/18", "seven cash deposits"]  # the three mistakes in the newcomer's report


def _said_wrong(check: Any) -> list[str]:
    return [p.said for s in check.statements for p in s.problems]


def _statement_as_excel() -> bytes:
    """The newcomer's statement as a bank's Excel download: a title above, dates and amounts as numbers."""
    rows: list[list[object]] = [["Account activity"], ["Account name", "Doe's Auto Sales"], []]
    for n, row in enumerate(csv.reader(STATEMENT.read_text(encoding="utf-8").splitlines())):
        if n == 0:
            rows.append(list(row))
            continue
        month, day, year = map(int, row[0].split("/"))
        rows.append([date(year, month, day), row[1], *(float(v.replace(",", "")) if v else "" for v in row[2:])])
    return excel({"Summary": [["See the next sheet"]], "Activity": rows})


# ── Files as people have them ──


@pytest.mark.parametrize("report", [REPORT, str(REPORT), REPORT.read_text(encoding="utf-8"), REPORT.read_bytes(), word_of(REPORT.read_text(encoding="utf-8"))], ids=["path", "name", "text", "bytes", "Word"])
@pytest.mark.parametrize("records", [STATEMENT, str(STATEMENT), STATEMENT.read_bytes(), STATEMENT.read_text(encoding="utf-8"), _statement_as_excel()], ids=["path", "name", "bytes", "text", "Excel"])
def test_every_way_in_finds_the_same_three_mistakes(report: Any, records: Any) -> None:
    check = check_report(report, records, holder="Doe's Auto Sales")
    assert _said_wrong(check) == WRONG
    assert check.verdict == "CONTRADICTS"
    assert (check.record_count, check.records_from, check.records_to) == (12, "2003-06-03", "2003-06-13")


def test_a_ledger_goes_in_as_an_object_and_as_a_file(tmp_path: Path) -> None:
    ledger = read_records(STATEMENT).ledger
    assert _said_wrong(check_report(REPORT, ledger)) == WRONG
    held = CanonicalLedger.build(
        namespace="n", entities=[{"id": "E1", "entity_type": "BUSINESS", "name": "Larkfield Produce LLC"}], accounts=[{"id": "A1", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[{"id": "R1", "entity_id": "E1", "account_id": "A1", "valid_from": "2020-01-01T00:00:00Z"}],
        transactions=[{"id": "T1", "event_type": "CASH_DEPOSIT", "target_account_id": "A1", "amount": "9500.00", "currency": "USD", "event_at": "2026-03-02T10:00:00Z", "posted_at": "2026-03-02T10:00:00Z"}],
    )
    (tmp_path / "ledger.json").write_text(json.dumps(held.to_dict()), encoding="utf-8")
    assert check_report("Larkfield Produce LLC deposited $9,500.00 in cash.", tmp_path / "ledger.json", subject_id="E1").verdict == "MATCHES"


def test_an_export_of_a_monitoring_system_is_known_by_its_columns() -> None:
    export = (
        "txn_id,sender_account_id,receiver_account_id,sender_entity_id,sender_name,receiver_entity_id,receiver_name,txn_amount,currency_code,txn_type,txn_status,payment_rail,txn_timestamp\n"
        "T1,A1,A2,E1,Larkfield Produce LLC,E2,Osprey Metals Ltd,9500.00,USD,WIRE,POSTED,Fedwire,2026-03-02T10:00:00Z\n"
    )
    read = read_records(export)
    assert read.ledger.entities["E2"].name == "Osprey Metals Ltd"
    assert check_report("Larkfield Produce LLC wired $9,500.00 to Osprey Metals Ltd.", export, subject_id="E1").verdict == "MATCHES"
    assert check_report("Larkfield Produce LLC wired $9,600.00 to Osprey Metals Ltd.", export, subject_id="E1").verdict == "CONTRADICTS"


@pytest.mark.parametrize(("report", "says"), [
    (b"%PDF-1.7 ...", "This is a PDF. Copy the report's text into a text file or a Word file"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1", "an old Word file (.doc) or one with a password"),
    (b"{\\rtf1 hello}", "This is an RTF file"),
    (excel({"S": [["Date", "Amount"]]}), "This is an Excel file. The report comes first and the records after --ledger."),
    (b"PK\x03\x04 broken", "This Word file is damaged or not what its name says"),
    (zipped({"other.xml": "<a/>"}), "This Word file is damaged"),
    (b"\x00\x01\x02binary", "This is not a text file"),
    (b"  \n ", "The report is empty."),
    (word(paragraph()), "The report is empty."),
    ("x" * 200_001, "longer than 200,000 characters"),
], ids=["PDF", "old Word", "RTF", "Excel", "broken", "other zip", "binary", "blank", "blank Word", "too long"])
def test_a_report_that_cannot_be_read_says_why(report: bytes | str, says: str) -> None:
    with pytest.raises(ReportFileError) as refused:
        read_report(report)
    assert says in str(refused.value)


def test_text_in_other_encodings_is_read() -> None:
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        assert read_report("The café paid €20.".encode(encoding))[0] == "The café paid €20."


@pytest.mark.parametrize(("records", "says"), [
    (b"%PDF-1.7", "This is a PDF. Download the statement as CSV from the bank"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1", "an old Excel file (.xls) or one with a password"),
    (b'{"a": 1}', "This JSON file is not an ARGUS ledger"),
    (b"[1, 2]", "This JSON file is not an ARGUS ledger"),
    (b'{"a": 1, "a": 2}', "This JSON file is not an ARGUS ledger"),
    (b"Name,Colour\nx,y\n", "I cannot tell which columns hold the date and the amount"),
    (excel({"S": [["Name", "Colour"], ["x", "y"]]}), "I cannot tell which columns hold the date and the amount"),
    (b"PK\x03\x04 broken", "This Excel file is damaged or not what its name says"),
    ("no-such-file.csv", "There is no file no-such-file.csv."),
])
def test_records_that_cannot_be_read_say_why(records: bytes | str, says: str) -> None:
    with pytest.raises(ReportFileError) as refused:
        read_records(records)
    assert says in str(refused.value)


def test_missing_files_and_folders_say_so(tmp_path: Path) -> None:
    for source, says in ((tmp_path / "gone.txt", "There is no file"), (tmp_path, "is a folder. Give me the report itself")):
        with pytest.raises(ReportFileError, match=says):
            read_report(source)


# ── Word ──


def test_word_is_read_as_a_person_reads_it() -> None:
    drawn = "<w:r><mc:AlternateContent><mc:Choice Requires='wps'><w:drawing><wps:txbx><w:txbxContent>{0}</w:txbxContent></wps:txbx></w:drawing></mc:Choice><mc:Fallback><w:pict><w:txbxContent>{0}</w:txbxContent></w:pict></mc:Fallback></mc:AlternateContent></w:r>"
    cell = "<w:tc>{}</w:tc>".format
    read = read_word(word(
        paragraph(words("The cus"), words("tomer deposited "), words("$9,5"), words("00.")),
        paragraph("<w:r><w:t>Account</w:t><w:tab/><w:t>1234</w:t><w:br/><w:t>Second line</w:t><w:noBreakHyphen/><w:t>x</w:t></w:r>"),
        paragraph(words("First item"), look='<w:numPr><w:ilvl w:val="0"/></w:numPr>'),
        paragraph(words("Before the box."), drawn.format(paragraph(words("In the box.")))),
        f"<w:tbl><w:tr>{cell(paragraph(words('June 3')))}{cell(paragraph(words('$9,800')))}</w:tr></w:tbl>",
        f"<w:sdt><w:sdtContent>{paragraph(words('In a content control.'))}</w:sdtContent></w:sdt>",
    ))
    assert read.text.split("\n") == ["The customer deposited $9,500.", "Account 1234", "Second line-x", "- First item", "Before the box.", "In the box.", "June 3 | $9,800", "In a content control."]
    assert read.notes == ()


def test_what_a_reader_could_miss_in_a_word_file_is_said() -> None:
    read = read_word(word(
        paragraph(words("He sent "), "<w:del><w:r><w:delText>four</w:delText></w:r></w:del>", f"<w:ins>{words('five')}</w:ins>", words(" wires.")),
        paragraph(words("Secret.", look="<w:vanish/>"), words(" Plain.", look='<w:vanish w:val="0"/>')),
        footnotes=f'<w:footnote w:type="separator" w:id="0">{paragraph(words("---"))}</w:footnote><w:footnote w:id="2">{paragraph(words("The wires went to Panama."))}</w:footnote>',
        comments=f'<w:comment w:id="0">{paragraph(words("Is this so?"))}</w:comment>',
        header1=paragraph(words("CONFIDENTIAL")),
    ))
    assert read.text == "He sent five wires.\nSecret. Plain.\n\nThe wires went to Panama."
    assert read.notes == (
        "The footnotes were read too. They stand at the end.",
        "The document has tracked changes. It was read as if all of them were accepted.",
        "The document has hidden text. It was read too.",
        "The comments in the margin were not read.",
        "Headers and footers were not read.",
    )


def test_a_word_file_may_not_carry_an_entity() -> None:
    bomb = zipped({"word/document.xml": '<!DOCTYPE d [<!ENTITY a "aaaa">]><w:document xmlns:w="w"><w:body><w:p><w:r><w:t>&a;</w:t></w:r></w:p></w:body></w:document>'})
    with pytest.raises(OfficeFileError):
        read_word(bomb)


# ── Excel ──


def test_excel_cells_come_out_as_people_see_them() -> None:
    inline = '<row r="3"><c r="A3" t="inlineStr"><is><t>typed</t></is></c><c r="C3" t="str"><v>made by a formula</v></c><c r="D3" t="d"><v>2026-03-02T09:30:00Z</v></c></row>'
    raw = excel({"S": [["Name", "When", "Amount", "Odd"], ["x", date(2026, 3, 2), 9500.1, 1234.5600000000002]]})
    parts = {i.filename: _part(raw, i.filename) for i in _names(raw)}
    parts["xl/worksheets/sheet1.xml"] = parts["xl/worksheets/sheet1.xml"].replace("</sheetData>", '<row r="6"><c r="B6" s="1"><v>46083.5</v></c><c r="C6"><v>-1.2E+3</v></c></row></sheetData>').replace('<row r="6">', inline + '<row r="6">')
    (sheet,) = read_excel(zipped(parts))
    assert sheet.rows == (
        ("Name", "When", "Amount", "Odd"), ("x", "2026-03-02", "9500.10", "1234.56"), ("typed", "", "made by a formula", "2026-03-02 09:30:00"), (), (), ("", "2026-03-02 12:00:00", "-1200.00"),
    )


def _names(raw: bytes) -> list[Any]:
    import zipfile

    return [i for i in zipfile.ZipFile(io.BytesIO(raw)).infolist() if i.filename != "[Content_Types].xml"]


def _part(raw: bytes, name: str) -> str:
    import zipfile

    return zipfile.ZipFile(io.BytesIO(raw)).read(name).decode("utf-8")


def test_a_mac_workbook_counts_its_days_from_1904() -> None:
    (sheet,) = read_excel(excel({"S": [[date(2026, 3, 2)]]}, from_1904=True))
    assert sheet.rows == (("2026-03-02",),)


def test_the_sheet_with_the_transactions_is_found_and_named() -> None:
    rows: list[list[object]] = [["Date", "Description", "Amount", "Balance"], [date(2026, 3, 2), "CASH DEPOSIT", 9500, 9500], [], [date(2026, 3, 3), "ATM WITHDRAWAL", -200, 9300]]
    read = read_records(excel({"Read me": [["hello"]], "March": rows}, hidden=frozenset({4})))
    assert sorted(read.ledger.transactions) == ["ROW-2", "ROW-4"]  # the rows of the file, though row 3 is empty
    assert read.notes[:2] == ('The transactions were read from the sheet "March".', "1 hidden row was read too.")
    two = read_records(excel({"March": rows, "April": rows[:2]}))
    assert two.notes[0] == 'The transactions were read from the sheet "March". "April" also holds transactions, which were not read.'


# ── One plain question ──

UNCLEAR_DATE = "Date,Description,Amount,Balance\n04/05/2026,CASH DEPOSIT,9500.00,9500.00\n"
UNCLEAR_SIDE = "Date,Reference,Amount\n2026-03-02,ALPHA,9500.00\n2026-03-03,BRAVO,9400.00\n"
UNCLEAR_COLUMN = "Date,Description,Amount,Received\n2026-03-02,WIRE SENT,-100.00,\n2026-03-03,TRANSFER,,9500.00\n"


def _args(report: str, ledger: str | None, **given: Any) -> argparse.Namespace:
    return argparse.Namespace(**{"report": report, "ledger": ledger, "holder": None, "account_number": None, "subject_id": None, "currency": "usd", "dates": None, "amounts": None, "column": None, **given})


@pytest.mark.parametrize(("statement", "report", "question", "options"), [
    (UNCLEAR_DATE, "$9,500.00 in cash was deposited on April 5, 2026.", 'Does "04/05/2026" mean April 5 or May 4?', ["--dates month-first", "--dates day-first"]),
    (UNCLEAR_SIDE, "The account received $9,500.00 on March 2, 2026.", "Every amount in this file is positive. Are these amounts money coming into the account, or going out?", ["--amounts in", "--amounts out"]),
    (UNCLEAR_COLUMN, "The account received $9,500.00 on March 3, 2026.", 'The column "Received" holds amounts where the columns I know have none', ['--column "Received=in"', '--column "Received=out"', '--column "Received=ignore"']),
], ids=["dates", "side", "column"])
def test_an_unclear_statement_asks_and_does_not_guess(tmp_path: Path, capsys: pytest.CaptureFixture[str], statement: str, report: str, question: str, options: list[str]) -> None:
    (tmp_path / "s.csv").write_text(statement, encoding="utf-8")
    (tmp_path / "r.txt").write_text(report, encoding="utf-8")
    files = (str(tmp_path / "r.txt"), str(tmp_path / "s.csv"))
    with pytest.raises(StatementQuestion):
        check_report(*files)

    # Not at a keyboard: the question, and what to add.
    assert cli_main(["verify", files[0], "--ledger", files[1]]) == 2
    said = capsys.readouterr()
    assert said.out == "" and question in said.err
    assert [o for o in options if o in said.err] == options
    first = options[0].replace('"', "").split(" ", 1)
    assert cli_main(["verify", files[0], "--ledger", files[1], *first]) == 0
    assert "Every statement agrees with the records." in capsys.readouterr().out

    # At a keyboard: a wrong key is asked again.
    keys: Callable[[str], str] = iter(["", "7", "1"]).__next__  # type: ignore[assignment]
    assert run(_args(*files), "text", ask=lambda _: keys()) == 0  # type: ignore[call-arg]
    assert f"One question first. {question}" in capsys.readouterr().out
    assert run(_args(*files), "text", ask=lambda _: "x") == 2


def test_the_question_as_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "s.csv").write_text(UNCLEAR_DATE, encoding="utf-8")
    assert run(_args(str(REPORT), str(tmp_path / "s.csv")), "json") == 2
    said = json.loads(capsys.readouterr().err)
    assert said["checked"] is False
    assert said["choices"] == {"April 5 (month first)": "--dates month-first", "May 4 (day first)": "--dates day-first"}


def test_a_column_nobody_understands_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["verify", str(REPORT), "--ledger", str(STATEMENT), "--column", "Received"]) == 2
    assert '--column takes a heading and what it holds, such as "Received=in"' in capsys.readouterr().err


# ── What the command says ──


def test_the_newcomers_files_work_unchanged(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["verify", str(REPORT), "--ledger", str(STATEMENT)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    assert "report.txt, checked against statement.csv: 12 transactions, June 3, 2003 to June 13, 2003" in said
    assert "WRONG (3)" in said and "NEEDS A PERSON (4)" in said
    assert '"$9,300": Your records show 1 cash deposit on June 9, 2003, for $9,800.00 (row 7).' in said
    assert "Do not sign yet. 3 statements do not agree with the records, and 4 more need someone who knows." in said
    assert "--holder \"Doe's Auto Sales\" and more can be checked." in said
    assert "Not in the report" not in said  # every transaction's amount stands in the report


def test_without_records_only_contradictions_inside_the_report_are_shown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The report lists six cash deposits and then says there were seven. That can be seen without any records."""
    assert run(_args(str(REPORT), None), "text") == 1
    said = " ".join(capsys.readouterr().out.split())
    assert '"seven cash deposits": Earlier the report lists 6 of them for the same time.' in said and "WRONG (1)" in said
    assert "To compare it with the records, add --ledger statement.csv" in said

    (tmp_path / "r.txt").write_text(REPORT.read_text(encoding="utf-8").replace("seven cash deposits", "six cash deposits"), encoding="utf-8")
    assert run(_args(str(tmp_path / "r.txt"), None), "text") == 3
    said = " ".join(capsys.readouterr().out.split())
    assert "To compare it with the records, add --ledger statement.csv" in said
    assert "The report does not contradict itself. None of its 7 statements was compared with any records." in said
    assert "AGREES" not in said and "NEEDS A PERSON" not in said


def test_what_the_report_leaves_out_is_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "s.csv").write_text("Date,Description,Amount,Balance\n2026-03-02,CASH DEPOSIT,9500.00,9500.00\n2026-03-03,WIRE TO OSPREY,-7000.00,2500.00\n", encoding="utf-8")
    (tmp_path / "r.txt").write_text("$9,500.00 in cash was deposited on March 2, 2026.", encoding="utf-8")
    assert run(_args(str(tmp_path / "r.txt"), str(tmp_path / "s.csv")), "text") == 0
    said = " ".join(capsys.readouterr().out.split())
    assert "Every statement agrees with the records." in said
    assert "Not in the report: 1 transaction (row 3). Nothing in the report gives its amount or counts it in." in said


def test_the_result_as_json_names_what_was_checked(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["verify", "--report", str(REPORT), "--ledger", str(STATEMENT), "--format", "json"]) == 1
    said = json.loads(capsys.readouterr().out)
    assert said["verdict"] == "CONTRADICTS" and said["counts"]["CONTRADICTS"] == 3
    assert len(said["report_sha256"]) == 64 and len(said["digest"]) == 64
    assert said["notes"] == ["Row 2 is a balance line, not a transaction."]


@pytest.mark.parametrize(("given", "says"), [
    (["report.txt", "--report", "other.txt"], "Give the report once"),
    (["report.txt", "--proposal", "draft.json"], "--proposal cannot go with a written report"),
    (["gone.txt"], "There is no file gone.txt"),
    (["gone.pdf"], "There is no file gone.pdf"),
])
def test_a_command_that_makes_no_sense_says_so(capsys: pytest.CaptureFixture[str], given: list[str], says: str) -> None:
    assert cli_main(["verify", *given]) == 2
    assert says in capsys.readouterr().err


# ── The same check for programs ──


def _request(**more: Any) -> dict[str, Any]:
    return {"report": REPORT.read_text(encoding="utf-8"), "records": STATEMENT.read_text(encoding="utf-8"), **more}


def test_an_agent_and_another_system_get_the_same_answer_as_a_person() -> None:
    direct = check_report(REPORT, STATEMENT).to_dict()
    answer, failed = ArgusMCPServer(signer=Ed25519Signer.generate()).call_tool("argus_check_report", _request())
    assert not failed and answer == {"checked": True, **direct}
    client = TestClient(create_sidecar_app())
    assert client.post("/v1/report/check", json=_request()).json() == answer
    files = {"report_base64": base64.b64encode(word_of(REPORT.read_text(encoding="utf-8"))).decode(), "records_base64": base64.b64encode(_statement_as_excel()).decode()}
    sent = client.post("/v1/report/check", json=files).json()
    assert [p["said"] for s in sent["statements"] for p in s["problems"]] == WRONG


def test_a_ledger_can_be_sent() -> None:
    ledger = read_records(STATEMENT).ledger.to_dict()
    said = check_request({"report": REPORT.read_text(encoding="utf-8"), "ledger": ledger})
    assert [p["said"] for s in said["statements"] for p in s["problems"]] == WRONG


@pytest.mark.parametrize(("statement", "sends"), [
    (UNCLEAR_DATE, [{"dates": "month-first"}, {"dates": "day-first"}]),
    (UNCLEAR_SIDE, [{"amounts": "in"}, {"amounts": "out"}]),
    (UNCLEAR_COLUMN, [{"columns": {"Received": m}} for m in ("in", "out", "ignore")]),
], ids=["dates", "side", "column"])
def test_a_program_gets_the_question_and_can_answer_it(statement: str, sends: list[dict[str, Any]]) -> None:
    asked = {"report": "$9,500.00 was received.", "records": statement}
    said = check_request(asked)
    assert said["checked"] is False and said["question"].endswith("?")
    assert [a["send"] for a in said["answers"]] == sends
    assert check_request({**asked, **sends[0]})["checked"] is True


def test_the_answer_decides_the_day() -> None:
    asked = {"report": "$9,500.00 was received.", "records": UNCLEAR_DATE}
    assert [check_request({**asked, "dates": d})["records_from"] for d in ("month-first", "day-first")] == ["2026-04-05", "2026-05-04"]


@pytest.mark.parametrize(("given", "says"), [
    ({}, "There is no report"),
    ({"report": "x", "report_base64": "eA=="}, "Send either report or report_base64, not both."),
    ({"report_base64": "not base64!"}, "report_base64 is not valid base64."),
    (_request(ledger={}), "Send either records or a ledger, not both."),
    (_request(dates="european"), '`dates` is "month-first" or "day-first"'),
    (_request(path="C:/x"), "I do not know path."),
    ({"report": str(REPORT)}, None),
    ({"report": "One wire was sent.", "records": str(STATEMENT)}, "I cannot tell which columns hold the date and the amount"),
], ids=["nothing", "twice", "base64", "records twice", "dates", "unknown", "a name as report", "a name as records"])
def test_a_request_that_makes_no_sense_is_refused_and_no_file_is_opened(given: dict[str, Any], says: str | None) -> None:
    """The name of a file on the server is text like any other. Reading it would hand the file to whoever asks."""
    if says is None:
        statements = check_request(given)["statements"]
        assert len(statements) == 1 and "report.txt" in statements[0]["text"]
        return
    with pytest.raises(ReportFileError, match=re.escape(says)):
        check_request(given)
    assert TestClient(create_sidecar_app()).post("/v1/report/check", json=given).status_code in (400, 422)


def test_the_route_takes_exactly_the_fields_of_the_schema() -> None:
    assert set(CheckReportRequest.model_fields) == set(REQUEST_SCHEMA["properties"])


def test_checking_a_report_is_allowed_while_everything_else_is_halted() -> None:
    client = TestClient(create_sidecar_app())
    halted = client.post("/v1/admin/emergency-halt", json={"reason": "Testing that reading still works.", "operator_id": "op-1"})
    assert halted.status_code == 200
    assert client.post("/v1/report/check", json=_request()).status_code == 200


def test_what_became_of_the_account_number_is_said() -> None:
    """A newcomer gave the wrong number and got the same answer, without a word about it."""
    unknown = check_report(REPORT, STATEMENT).statements[0]
    assert unknown.status == "NEEDS_A_PERSON" and "do not give the number of the account, so 1234567 was not compared" in unknown.reason
    other = check_report(REPORT, STATEMENT, account_number="7654321").statements[0]
    assert "Your records are of account 7654321, not 1234567." in other.reason
    same = check_report(REPORT, STATEMENT, account_number="1234567").statements[0]
    assert "account 1234567" not in same.reason and "not compared" not in same.reason


def test_a_wrong_statement_also_says_what_else_is_open(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["verify", str(REPORT), "--ledger", str(STATEMENT)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    assert 'Your records also say nothing about "payable", "Doe", "Auto", "XYZ".' in said


def test_help_begins_with_the_job(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["--help"]) == 0
    first = capsys.readouterr().out.split("positional arguments")[0]
    assert "check a suspicious activity report against the bank's records" in first and "argus verify report.docx --ledger statement.csv" in first


def test_a_newcomers_word_and_excel_files() -> None:
    """Invented by another test user, as a bank would export them: names above the table and a balance below it. Their four mistakes are wrong, and nothing else."""
    own = Path("tests/fixtures/newcomer_excel")
    check = check_report(own / "report.docx", own / "statement.xlsx")
    wrong = {s.number: s.reason for s in check.statements if s.status == "CONTRADICTS"}
    assert sorted(wrong) == [5, 11, 13, 14]
    for number, says in ((5, "$75,500.00"), (11, "4 wires to Oskarsen Trading"), (13, "Calder Brook Holdings"), (14, "March 26, 2025")):
        assert says in wrong[number], wrong[number]
    assert check.statements[0].status == "NO_CLAIM" and check.unknown_names == ()  # its title, and nobody else's account


def test_a_newcomers_own_report() -> None:
    """Invented by a test user with four planted mistakes: a total, a date, a sender and a count. Those four are wrong, and nothing else."""
    own = Path("tests/fixtures/newcomer_own")
    check = check_report(own / "report.txt", own / "statement.csv")
    wrong = {s.number: s.reason for s in check.statements if s.status == "CONTRADICTS"}
    assert sorted(wrong) == [4, 11, 12, 14]
    for number, says in ((4, "$85,200.00"), (11, "$28,000.00 on March 23, 2026"), (12, "Selwick Import Group"), (14, "3 wires")):
        assert says in wrong[number], wrong[number]
