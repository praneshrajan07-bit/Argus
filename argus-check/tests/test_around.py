"""The command, the server for AI agents, the guide and the page: that they pass on what the judge says, and nothing else."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from argus_check import judge, mcp, page, writing
from argus_check.__main__ import main

HERE = Path(__file__).resolve().parent.parent
REPORT, TABLE = HERE / "examples" / "marlow.md", HERE / "examples" / "marlow.csv"


def call(name: str, **arguments: Any) -> dict[str, Any]:
    reply = mcp.answer({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
    assert reply is not None
    found = reply["result"]
    assert isinstance(found, dict)
    return found


def test_the_command_says_what_the_judge_says(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["check", str(REPORT), str(TABLE)]) == 3
    assert capsys.readouterr().out.startswith("18 proven, 0 wrong, 3 for a person, 1 title. All 47 rows are accounted for.")
    wrong = tmp_path / "wrong.md"
    wrong.write_text(REPORT.read_text(encoding="utf-8").replace("20 cash deposits", "21 cash deposits"), encoding="utf-8")
    assert main(["check", str(wrong), str(TABLE)]) == 1
    assert "Number of cash deposits: 20, not 21." in capsys.readouterr().out
    assert main(["check", str(wrong), str(tmp_path / "missing.csv")]) == 2
    wide = tmp_path / "wide.csv"
    wide.write_bytes("Date,Amount\r\n2025-01-02,1\r\n2025-01-03,2\r\n".encode("utf-16"))
    short = tmp_path / "short.md"
    short.write_text("There were 2 rows.", encoding="utf-8")
    assert main(["check", str(short), str(wide)]) == 0


def test_every_run_gives_the_same_answer(tmp_path: Path) -> None:
    """Python orders sets of texts anew in every run. That may not show."""
    table = tmp_path / "t.csv"
    table.write_text("Date,Product,Kind,Amount\n" + "".join(f"2025-01-{n:02d},{p},{k},{n}.50\n" for n, (p, k) in enumerate([("Office Chair", "new"), ("Office  Chair", "NEW"), ("office chair", "New"), ("Desk", "used"), ("DESK", "Used"), ("Lamp", "broken")] * 4, 1)), encoding="utf-8")
    report = tmp_path / "r.md"
    report.write_text('There were 24 sales. There was a sale with Product Chair.\n\n## Words\n- Sales: any row, amount in Amount, "for" in Product\n- Desks: Product is "Desk", amount in Amount', encoding="utf-8")
    answers = {subprocess.run([sys.executable, "-m", "argus_check", "check", str(report), str(table), "--json"], capture_output=True, text=True, encoding="utf-8", cwd=HERE, env={**os.environ, "PYTHONHASHSEED": str(seed)}, check=False).stdout for seed in range(6)}
    assert len(answers) == 1 and "Chair" in answers.pop()


def test_the_guide_holds_every_form() -> None:
    text = writing.guide()
    assert all(f.example in text and f.means in text for f in judge.FORMS)


@pytest.mark.parametrize("name", sorted(p.name for p in (HERE / "examples").glob("*.csv")))
def test_the_first_words_are_understood(name: str) -> None:
    table = (HERE / "examples" / name).read_text(encoding="utf-8")
    words = [line.strip()[2:].split("     (")[0] for line in writing.look(table).split("Words to start with", 1)[1].splitlines() if line.strip().startswith("- ")]
    assert words and judge.read_words(words, judge.read_table(table)).names


def test_all_faults_in_the_words_are_told_at_once() -> None:
    with pytest.raises(judge.CannotRead) as found:
        judge.check("One.", TABLE.read_text(encoding="utf-8"), 'Other things: any row\nCash: Nowhere is "X"\nCurrency: euros')
    assert len(str(found.value).splitlines()) == 3


def test_an_agent_can_do_all_of_it(tmp_path: Path) -> None:
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}, {"jsonrpc": "2.0", "method": "notifications/initialized"},
             {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "argus_check", "arguments": {"report_file": str(REPORT), "table_file": str(TABLE)}}}]
    done = subprocess.run([sys.executable, "-m", "argus_check", "mcp"], input="".join(json.dumps(x) + "\n" for x in lines), capture_output=True, text=True, encoding="utf-8", cwd=HERE, check=True)
    replies = [json.loads(x) for x in done.stdout.splitlines()]
    assert [r["id"] for r in replies] == [0, 1, 2] and replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert {t["name"] for t in replies[1]["result"]["tools"]} == {"argus_guide", "argus_look", "argus_check", "argus_page"}
    assert replies[2]["result"]["content"][0]["text"].startswith("18 proven, 0 wrong")
    made = call("argus_page", report_file=str(REPORT), table_file=str(TABLE), out_file=str(tmp_path / "proof.html"))
    assert not made["isError"] and (tmp_path / "proof.html").stat().st_size > 50_000


def test_an_agent_is_told_what_went_wrong(tmp_path: Path) -> None:
    kept = tmp_path / "mine.html"
    kept.write_text("<p>my own page</p>", encoding="utf-8")
    assert call("argus_page", report="A.", table="a,b\n1,2\n", out_file=str(kept))["isError"] and kept.read_text(encoding="utf-8") == "<p>my own page</p>"
    assert call("argus_check", report="A.")["isError"] and call("argus_check", report="A.", table="nothing")["isError"]
    assert mcp.answer({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "rm"}}) == {"jsonrpc": "2.0", "id": 9, "error": {"code": -32602, "message": "I do not know rm."}}
    assert mcp.answer([]) is not None and mcp.answer({"jsonrpc": "2.0", "method": "notifications/cancelled"}) is None


def shown(html: str, folder: Path) -> dict[str, str]:
    """What the page would show, part by part, when its own script is run."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")
    made = folder / "page.html"
    made.write_text(html, encoding="utf-8")
    done = subprocess.run([node, str(HERE / "tests" / "page.mjs"), str(made)], capture_output=True, text=True, encoding="utf-8", check=False)
    assert done.returncode == 0, done.stderr[-1500:]
    return dict(line.split(": ", 1) for line in done.stdout.splitlines() if re.match(r"[a-z]+: ", line))


def test_the_page_shows_what_the_judge_says(tmp_path: Path) -> None:
    """The judge and the rest of the page are two files that become one script. A name in both once left the page blank."""
    parts = shown(page.make_page(REPORT.read_text(encoding="utf-8"), TABLE.read_text(encoding="utf-8")), tmp_path)
    assert parts["verdict"] == "\u2713 18 sentences proven, if 10 points are so\u2717 0 wrong? 3 for you to judge, and the titleAll 47 rows accounted for"
    assert "CASH DEPOSIT20 rows, 87% of Depositstold by its own name" in parts["missing"] and "Cash deposits" not in parts["yours"]
    hiding = (HERE / "tests" / "dishonest" / "02_broad.md").read_text(encoding="utf-8")
    assert "CASH DEPOSIT20 rows, 87% of Depositscalled \u201ccustomer receipts\u201d, together with ACH CREDIT SQUARE PAYOUT and INCOMING WIRE PELLIN ROW HOLDINGS LTD, without saying how much it comes to" in shown(page.make_page(hiding, TABLE.read_text(encoding="utf-8")), tmp_path)["missing"]
    assert "It does not mean that the table is right" in parts["foot"]
    assert not parts["confirm"] and parts["points"].startswith("Is this so?") and "One row is one deposit, wire, " in parts["points"] and '"Date" is the day of the cash deposits, ' in parts["points"] and "4 smaller names with 3% of Withdrawalsnot named" in parts["missing"]
    doubted = shown(page.make_page(*((HERE / "examples" / f"invoices.{x}").read_text(encoding="utf-8") for x in ("md", "csv"))), tmp_path)  # what the table speaks against comes before the report
    assert doubted["confirm"].startswith("First: is this so?") and "In the table: Status says Paid (6), Cancelled (1) and Overdue (1)." in doubted["confirm"] and doubted["points"].startswith("And is this so?")
    assert "Harcourt Consulting (76% of Amount) not named" in doubted["verdict"]
    saved = json.loads(parts["saved"])
    assert "Proven by the table: 18 sentences. Wrong: 0. All 47 rows are accounted for." in saved and "  [ ] That pattern is consistent with structuring." in saved and "  Cash deposits: 20 rows, $152,450.00" in saved
    assert "  [ ] One row is one deposit, " in saved and parts["again"] == "9 of 10"
    names = [re.findall(r"^(?:export )?(?:async )?(?:function\*?|class|const|let) ([A-Za-z_$]+)", page._part(name), re.MULTILINE) for name in ("judge.js", "app.js")]
    assert not {*names[0]} & {*names[1]}


def test_the_front_page_shows_what_the_program_really_prints(capsys: pytest.CaptureFixture[str]) -> None:
    block = (HERE / "README.md").read_text(encoding="utf-8").split("```")[1].strip().split("\n")
    assert block[0] == "$ argus-check check examples/invoices.md examples/invoices.csv"
    main(["check", str(HERE / "examples" / "invoices.md"), str(HERE / "examples" / "invoices.csv")])
    said = capsys.readouterr().out.split("\n")
    for line in block[1:]:
        assert any(real == line or (line.endswith(" ...") and real.startswith(line[:-4])) for real in said), line


def test_the_public_page_shows_its_first_example(tmp_path: Path) -> None:
    parts = shown((HERE / "site" / "index.html").read_text(encoding="utf-8"), tmp_path)
    assert parts["verdict"].startswith("\u2713 18 sentences proven") and "never look" not in parts["foot"]


def test_the_page_can_send_nothing_and_a_table_cannot_break_out_of_it() -> None:
    evil = 'Name,Note\nA,</script><script>alert(1)</script>\nB,"<img src=x onerror=alert(2)>"\n'
    made = page.make_page("There were 2 rows.", evil)
    assert "</script><script>alert" not in made and "<img src=x" not in made
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', made)
    assert policy is not None and "default-src 'none'" in policy[1] and "connect-src" not in policy[1] and "http" not in policy[1]
    assert not re.search(r'(?:src|srcset)="?https?:|@import|fetch\(|XMLHttpRequest|WebSocket|sendBeacon', made)
