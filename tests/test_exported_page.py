"""An exported page, opened from disk in a real browser: green only when untouched, red and marked when somebody changed it."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from argus_verify.crypto import Ed25519Signer
from argus_verify.dossier import compile_mrm_examination_dossier, export_mrm_examination_dossier
from argus_verify.policy import us_bsa_institutional_policy_pack
from argus_verify.ui.html_renderer import render_inspector_html
from argus_verify.ui.offline_page import as_one_file, page_fingerprint
from argus_verify.ui.view_model import _format_verdict_guidance, build_inspector_view_model, build_showcase_artifacts

_KEPT = re.compile(r'<script id="argus-page-fingerprint" type="application/json">(.*?)</script>\n', re.DOTALL)


@pytest.fixture(scope="module")
def pages() -> dict[str, str]:
    """One exported page for each verdict: approved, waiting for a person, tampered with before export."""
    return {
        name: as_one_file(render_inspector_html(build_inspector_view_model(artifact), case_links=(), md_href="./index.md", home_href="./index.html"))
        for name, artifact in build_showcase_artifacts().items()
    }


def _swap(old: str, new: str) -> Callable[[str], str]:
    def edit(page: str) -> str:
        at = page.index(old, page.index("<body>"))
        return page[:at] + new + page[at + len(old):]
    return edit


def _amount_in_the_report(page: str) -> str:
    at = page.index("29500", page.index('class="narrative-body"'))
    return page[:at] + "19500" + page[at + 5:]


def _by_someone_who_knows_the_check(page: str) -> str:
    """The amount is changed and the page's fingerprint is made anew. The signature still covers the old text."""
    changed = _amount_in_the_report(_KEPT.sub("", page))
    before_script = changed[: changed.rindex("<script>")] + "</body>\n</html>\n"
    fingerprint, marks = page_fingerprint(before_script)
    kept = json.dumps({"marks": marks, "sha256": fingerprint}, separators=(",", ":"))
    return _KEPT.sub(lambda m: m.group(0).replace(m.group(1), kept), _amount_in_the_report(page))


EDITS: dict[str, Callable[[str], str]] = {
    "a name": _swap("Apex Trading LLC", "Apex Tradings LLC"),
    "an amount in the report": _amount_in_the_report,
    "a hidden row": _swap("<tr id=", "<tr hidden id="),
    "an added line": _swap('<main id="main-workpaper"', '<p>Cleared by the examiner.</p><main id="main-workpaper"'),
    "a warning taken out": _swap('<div class="scope-strip"', '<div class="scope-strip is-hidden"'),
    "the data behind the page": _swap('"unresolved_typed_hole_count":0', '"unresolved_typed_hole_count":3'),
}


# ── What holds without a browser ──


def test_the_page_is_one_file_and_can_reach_nothing(pages: dict[str, str]) -> None:
    for page in pages.values():
        assert not re.search(r'<link[^>]*rel="stylesheet"|<script[^>]*\ssrc=|url\(|@import', page)
        policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', page)
        assert policy is not None
        assert "default-src 'none'" in policy.group(1).replace("&#x27;", "'")
        assert "connect-src" not in policy.group(1) and "'self'" not in policy.group(1).replace("&#x27;", "'")
        assert "unsafe" not in policy.group(1)


def test_a_page_is_never_green_before_it_was_checked(pages: dict[str, str]) -> None:
    approved = pages["demo"]
    assert 'class="verdict-banner verdict-pending" data-after-check="verdict-approved"' in approved
    assert "[NOT CHECKED YET]" in approved and "nothing was checked: do not rely on the page" in approved
    # The other verdicts warn from the start.
    assert 'class="verdict-banner verdict-hole-open"' in pages["demo-hole-open"]
    assert 'class="verdict-banner verdict-tampered"' in pages["demo-tampered"]


@pytest.mark.parametrize("edit", EDITS.values(), ids=list(EDITS))
def test_any_edit_changes_the_fingerprint(pages: dict[str, str], edit: Callable[[str], str]) -> None:
    page = _KEPT.sub("", pages["demo"])
    assert page_fingerprint(edit(page))[0] != page_fingerprint(page)[0]


@pytest.mark.parametrize(("page", "problem"), [
    ("<title>t</title><body><noscript>x</noscript></body>", "cannot be exported as one file"),
    ("<title>t</title><body><p>never closed</body>", "<p> is never closed"),
    ("<title>t</title><body></div></body>", "closes nothing"),
])
def test_a_page_a_browser_would_read_differently_is_refused(page: str, problem: str) -> None:
    with pytest.raises(ValueError, match=re.escape(problem)):
        page_fingerprint(page)


def test_the_verdict_names_only_the_checks_that_were_made() -> None:
    vm = build_inspector_view_model(build_showcase_artifacts()["demo"])
    made = [step for step in vm.morphism_chain if step.status.startswith("VERIFIED")]
    without = _format_verdict_guidance(
        vm.verdict, (replace(made[0], status="NOT_PINNED"), *made[1:]), unresolved_count=0, first_failing_morphism=None, epistemic_scope_notices=(),
    )
    assert without.startswith(f"All {len(made) - 1} pinned proof morphism(s)")
    assert f"Not supplied, so not checked: {made[0].morphism_id}." in without


# ── In a real browser ──


def _browser() -> str:
    on_windows = [Path(os.environ.get(v, "")) / tail for v in ("ProgramFiles", "ProgramFiles(x86)") for tail in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")]
    for candidate in ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "msedge", *map(str, on_windows)):
        if found := shutil.which(candidate) or (candidate if Path(candidate).is_file() else None):
            return found
    if os.environ.get("CI"):
        pytest.fail("No browser on this machine, so no exported page was opened")
    pytest.skip("needs Chrome or Edge")


def _opened(page: str, folder: Path, name: str) -> str:
    """What the page has become after a browser opened it from disk and its script ran."""
    path = folder / f"{name}.html"
    path.write_bytes(page.encode("utf-8"))
    ran = subprocess.run(
        [_browser(), "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage", "--disable-extensions", "--no-first-run", "--disable-background-networking",
         f"--user-data-dir={folder / ('profile-' + name)}", "--virtual-time-budget=5000", "--dump-dom", path.as_uri()],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, check=False,
    )
    assert ran.returncode == 0 and "</html>" in ran.stdout, ran.stderr[:400]
    return ran.stdout


def _said(dom: str) -> tuple[str, str]:
    banner, token = re.search(r'id="verdict-banner" class="verdict-banner ([a-z-]+)"', dom), re.search(r'id="verdict-token"[^>]*>([^<]*)<', dom)
    assert banner is not None and token is not None
    return banner.group(1), token.group(1)


@pytest.fixture(scope="module")
def opened(pages: dict[str, str], tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    _browser()
    folder = tmp_path_factory.mktemp("opened")
    signer = Ed25519Signer.generate()
    dossier = compile_mrm_examination_dossier(institution_id="FIRST BANK", policy_pack=us_bsa_institutional_policy_pack(), audience="INTERNAL_MRM_VALIDATOR", signer=signer)
    export_mrm_examination_dossier(dossier, folder / "dossier")
    jobs = dict(pages)
    jobs |= {f"edited {i}": edit(pages["demo"]) for i, edit in enumerate(EDITS.values())}
    jobs["knowing"] = _by_someone_who_knows_the_check(pages["demo"])
    jobs["script edited"] = pages["demo"].replace("unchanged = digest === kept.sha256;", "unchanged = true;")
    jobs["dossier"] = (folder / "dossier" / "index.html").read_text(encoding="utf-8")
    with ThreadPoolExecutor(4) as side_by_side:
        doms = side_by_side.map(lambda job: _opened(job[1], folder, job[0].replace(" ", "-")), jobs.items())
        return dict(zip(jobs, doms, strict=True))


def test_an_untouched_page_checks_itself_and_turns_green(opened: dict[str, str]) -> None:
    assert _said(opened["demo"]) == ("verdict-approved", "[SEALED &amp; SIGNED // VERIFIED_MLRO_APPROVED]")
    assert 'data-webcrypto-state="VERIFIED"' in opened["demo"]
    assert "That does not prove who made it" in opened["demo"]
    assert _said(opened["demo-hole-open"])[0] == "verdict-hole-open"
    assert _said(opened["demo-tampered"])[0] == "verdict-tampered"
    assert _said(opened["dossier"])[0] == "verdict-approved"
    for name in ("demo", "demo-hole-open", "demo-tampered", "dossier"):
        assert f'data-page-check="{"NOT_AS_SIGNED" if name == "demo-tampered" else "UNCHANGED"}"' in opened[name], name
        assert name == "demo-tampered" or not re.search(r'class="[^"]*changed-after-export', opened[name]), name


@pytest.mark.parametrize("number", range(len(EDITS)), ids=list(EDITS))
def test_an_edited_page_turns_red(opened: dict[str, str], number: int) -> None:
    dom = opened[f"edited {number}"]
    assert _said(dom) == ("verdict-tampered", "[CHANGED AFTER EXPORT]")
    assert "Something on this page was changed after it was exported. Do not rely on it" in dom
    assert re.search(r'class="verdict-guidance is-hidden"', dom), "the old verdict may not stand under a red heading"
    assert re.search(r'<body class="[^"]*page-changed', dom), "nothing under it may stay green"


def test_the_changed_words_are_marked(opened: dict[str, str]) -> None:
    for number, words in ((0, "Apex Tradings LLC"), (1, "19500"), (3, "Cleared by the examiner.")):
        marked = re.findall(r'<[a-z]+[^>]*class="[^"]*changed-after-export[^"]*"[^>]*>([^<]*)', opened[f"edited {number}"])
        assert any(words in text for text in marked), marked


def test_a_new_fingerprint_does_not_help_against_the_signature(opened: dict[str, str]) -> None:
    dom = opened["knowing"]
    assert _said(dom)[0] == "verdict-tampered"
    assert "SHOWN_TEXT_IS_NOT_THE_SIGNED_ONE" in dom
    assert "What this page shows is not what was signed" in dom


def test_a_page_whose_check_did_not_run_says_so(opened: dict[str, str]) -> None:
    """The browser refuses an edited script, because the page's own policy names the one it was exported with."""
    assert _said(opened["script edited"]) == ("verdict-pending", "[NOT CHECKED YET]")
    assert "nothing was checked: do not rely on the page" in opened["script edited"]
