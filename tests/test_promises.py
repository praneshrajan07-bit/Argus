"""The README may promise only what a command proves, and the command that checks this has to notice when it does not."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from scripts import verify_promises

ROOT = Path(__file__).parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
PROMISES = (ROOT / "PROMISES.md").read_text(encoding="utf-8")


def test_every_promise_has_its_proof() -> None:
    assert verify_promises.missing(README, PROMISES) == []
    assert README.count("](PROMISES.md#p") == PROMISES.count('<a id="p') >= 9


@pytest.mark.parametrize("name", [f"P{n}" for n in range(1, 10)])
def test_a_promise_whose_proof_is_gone_is_noticed(name: str) -> None:
    without = "\n".join(line for line in PROMISES.splitlines() if f"></a>{name} |" not in line)
    assert verify_promises.missing(README, without) == [f"{name} is promised in README.md and has no proof in PROMISES.md."]
    unsaid = "\n".join(line for line in README.splitlines() if f"[{name}](PROMISES.md" not in line)
    assert verify_promises.missing(unsaid, PROMISES) == [f"{name} has a proof in PROMISES.md and is promised nowhere in README.md."]


def test_a_new_promise_without_a_proof_is_noticed() -> None:
    bold = README.replace("9. Only cash", "10. It never makes a mistake.\n9. Only cash")
    assert verify_promises.missing(bold, PROMISES) == ["This promise names no proof: 10. It never makes a mistake."]
    assert verify_promises.missing("# ARGUS\n", "") == ["README.md makes no promises that this script can find."]


def test_a_proof_that_runs_nothing_proves_nothing() -> None:
    held, _ = verify_promises._run("python -m pytest -q tests/test_promises.py -k no_test_has_this_name")
    assert not held
    assert not verify_promises._run("no-such-command --at-all")[0]


def test_a_failing_proof_stops_the_release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "README.md").write_text("## What it promises\n\n1. It works. [P1](PROMISES.md#p1)\n", encoding="utf-8")
    for command, code in (("python -c pass", 0), ('python -c "raise SystemExit(3)"', 1)):
        (tmp_path / "PROMISES.md").write_text(f'| <a id="p1"></a>P1 | It works. | `{command}` |\n', encoding="utf-8")
        monkeypatch.setattr(verify_promises, "ROOT", tmp_path)
        monkeypatch.setattr(sys, "argv", ["verify_promises.py"])
        assert verify_promises.main() == code
        assert ("Every promise holds." in capsys.readouterr().out) is (code == 0)


def test_the_readme_states_the_latest_blind_round() -> None:
    assert verify_promises.latest_round() == ""


def test_a_better_figure_than_the_measured_one_is_noticed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "tests" / "fixtures").mkdir(parents=True)
    (tmp_path / "tests" / "fixtures" / "README.md").write_text((ROOT / "tests" / "fixtures" / "README.md").read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "README.md").write_text(README.replace(" true ones confirmed", "0 true ones confirmed"), encoding="utf-8")
    monkeypatch.setattr(verify_promises, "ROOT", tmp_path)
    assert "came to" in verify_promises.latest_round()


def test_the_example_in_the_readme_is_what_the_command_prints() -> None:
    done = subprocess.run([sys.executable, "-m", "argus_verify.cli", "verify", "tests/fixtures/newcomer/report.txt", "--ledger", "tests/fixtures/newcomer/statement.csv"],
                          cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False, timeout=60, env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
    shown = README.partition("```text\n")[2].partition("```")[0].splitlines()
    assert done.returncode == 1 and len(shown) == 4
    for line in shown:
        assert line in done.stdout.splitlines(), line
