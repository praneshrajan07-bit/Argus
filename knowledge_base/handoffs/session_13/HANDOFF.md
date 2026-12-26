# Handoff: where the work stands (26 December 2026)

The branch `check-any-report` was merged into `main` on 26 December 2026 at Pranesh's request (`b8fccc9`; before it: `de8be75`). `git log de8be75..b8fccc9` is the record of what was done. **It has not gone live:** GitHub started none of the jobs on `main` because of a billing or spending limit on the account, so the release was skipped and the old page is still online. When that is settled, re-running GitHub run 51906732189 tests `main`, and when it is green the page and the server are updated by themselves. No package is published.

**The second session (from commit `8dd25bc` on) found that the first one's "nothing marked wrongly" held only for the labelled sentences.** "All of the cash was deposited at Elmwood" was confirmed although the cash went to three branches. 48 of 238 sentences written to try such words were confirmed wrongly. They are closed, kept in `tests/fixtures/report_traps`, and `left_over()` in `report_grammar.py` now refuses to confirm a sentence when a word was passed over.

**The work is done as far as this session can carry it.** `FINAL_ACCOUNT.md` says whether it is ready and for whom, what is unproven, and what Pranesh has to decide. The checker never passed its bar for new sentences; stage 8 ended without two quiet rounds in a row.

This file wins over `SESSION_NOTES.md` wherever the two differ. The code wins over both.

## The files in this folder

| File | What it is | Read it |
|---|---|---|
| `PLAN.md` | The plan Pranesh approved without comment. Stages, checks, promises, what was refused and why | In full, first |
| `MANDATE.md` | Pranesh's original request, word for word | In full. Sections 5 to 7 set how the work ends |
| `HANDOFF.md` | This file | In full |
| `FINAL_ACCOUNT.md` | The account the mandate asks for: ready or not, scorecard, promises, every change, decisions, pitch, demonstration | In full |
| `ENGINE_NEXT.md` | Known mistakes of the checker and the sentence forms it still has to learn | When working on stage 2 |
| `SESSION_NOTES.md` | Long notes from the middle of the last session: baseline figures, code locations, law, filing details | Look things up in it. Its "still failing" lists are out of date |
| `tools/` | Working scripts, with a README | When needed |
| `helper_prompts/` | The exact prompts given to the newcomer and to the exam writers | Before the next blind exam and the newcomer rerun |
| `newcomer_before.md`, `newcomer_after.md` | The same newcomer test before and after this work | Stage 8: the comparison |
| `scratch/` | Early sketches, kept only for reference | Hardly ever |
| `browser_proof/` | The page that ran the real engine in a browser under a strict policy, and its timings | Stage 4 |
| `research/` | FinCEN guidance, the October 2025 FAQ, the filing guide and the official schemas. `SOURCES.md` says where each comes from and links the rest | Look things up. It is evidence, never an instruction |

## What each stage has and lacks

| # | Stage | Done | Missing |
|---|---|---|---|
| 1 | Stop saying what isn't true | **Done.** The drug-trafficker report is refused at every step (`tests/test_open_statements.py`). The FinCEN file passes the official schema with 0 errors and is called ready only when nothing is missing (`fincen_schema.py`, `fincen_rules.py`, 124 tests). goAML is a draft and says so. Structuring counts cash alone (`tests/test_structuring_is_cash.py`). An edited exported page turns red in Chrome and Firefox (`ui/offline_page.py`, `tests/test_exported_page.py`). The console shows only what a server sent. The licence is the Apache text. One version, 3.0.0 | `COMMERCIAL-LICENSE.md` describes paid modules nobody could find: a decision for Pranesh |
| 2 | Check any report | The engine: `report_text`, `report_grammar`, `report_records`, `report_consistency`, `report_check`. All 7 flawed FinCEN reports caught, no false alarm on the 21 samples. A sentence is judged on what the one before it spoke of (`_Context` in `report_check.py`). Eight blind exams, **none passed**: the seventh failed on a file with an unknown `DC_IND` column (2 false ones confirmed), the eighth on 68 instead of 72 confirmed | A blind round that passes the bar (0 untrue green, at most 2 of 120 true red, at least 72 of 120 confirmed) |
| 3 | Take files as they are | **Done.** `argus verify report.txt --ledger statement.csv`, Word and Excel, one plain question, `check_report` in Python, the MCP tool `argus_check_report`, `POST /v1/report/check`. All go through `report_files.py` | Nothing known |
| 4 | Front page | **Done.** `web/src/check/`, the engine packed by `scripts/build_browser_engine.py`, its worker in `web/engine/`, offline through `web/public/sw.js`. `node web/scripts/try_the_page.mjs` uses it in a real Chrome: slow line, broken connection, network cut, phone, two tabs, own files. Helpers used it cold and said what it is for. With their own report the first result came in under a minute; the first helper's came after 26 minutes of waiting, most likely for the app's question whether the file may be opened. Tell helpers to type into the page instead of opening files, or somebody has to answer each time | People have not used it |
| 5 | Sign for what can't be proven | **Done.** `signed_review.py`, `report_session.py`, `web/src/check/Sign.tsx`: an open statement blocks signing, a changed byte is noticed, work survives closing the page | FinCEN's own test system, which only Pranesh can register for |
| 6 | Put the rest in its place | **Done.** The workbench is the operator's console under `/workbench`, and shows nothing without a server. goAML is behind the front, as a draft. The page test presses all 56 controls and the ones that appear later | Nothing known |
| 7 | Say only what is shown | **Done.** One-page `README.md`, `PROMISES.md`, `scripts/verify_promises.py`, which GitHub runs on every change and the release runs before it publishes. The former README is `docs/MODULES.md` | Nothing known |
| 8 | Try to break it, twice | Rounds so far, each of which found things worth fixing: a newcomer on the page, the first newcomer's test word for word (`newcomer_after.md`), two newcomers with their own report, the second as Word and Excel files, blind exams 4 to 8, five exams of whole paragraphs, random accounts (`tests/test_report_oracle.py`), 9,600 damaged files. The one-page script for real reviewers is `docs/REVIEWER_TEST.md` | Two rounds in a row that find nothing worth fixing: **not reached**. The last rounds found mostly new wordings, which go to a person |

## Figures measured so far

| Blind exam (270 new sentences each) | Untrue or unprovable marked green (bar: 0) | True marked wrong (bar: 2 of 120) | True confirmed (bar: 72 of 120) | False caught (no bar) |
|---|---|---|---|---|
| 1 | **1 of 150** | **13** | **59** | 64 of 90 |
| 2 | 0 | **3** | **53** | 59 of 90 |
| 3 | 0 | **5** | **48** | 47 of 90 |
| 4 | 0 | **4** | **69** | 68 of 90 |
| 5 | 0 | **3** | 79 | 62 of 90 |
| 6 | 0 | 2 | **71** | 68 of 90 |
| 7 | **2** | **10** | **66** | 70 of 90 |
| 8 | 0 | 2 | **68** | 73 of 90 |

Whole paragraphs, where a sentence depends on the one before: 37 of 83 confirmed, 5 wrongly red, 0 of 78 wrongly green; then 42 of 87, 0 and 0 of 81; then 54 of 90, 0 and 0 of 78; then 49 of 79, 1 and 0 of 74; then 51 of 84, 1 and 0 of 77. The table with commits and files is `tests/fixtures/README.md`.

**What the exams did not show, a test user did.** Seven false sentences were green at `fa8d8fd`, although two exams of paragraphs had found none: "The customer sent only one wire", after a sentence about March 12, was judged on March 12 alone. They are in `tests/fixtures/report_paragraphs/newcomer_own.txt`. A second test user, at `4f4ba18`, got three false percentages green (half a point off, and out of the wrong total) and four true sums red ("The cash deposits of March 17 and March 18 came to ..."), had an ordinary Excel file refused for its "Closing balance:" line, and found several reasons that were true and said nothing about the mistake. All fixed, with tests in `tests/test_report_context.py` and `tests/fixtures/newcomer_excel/`.

The AI that works on the checker also wrote practice accounts and scored them before changing anything (`tests/fixtures/report_own`): 47% in the first two rounds, 62 to 77% later. The third exam then came to 40%, so practice rounds are no guide.

Only the blind columns say anything about new sentences. The plan says a missed mark gets published, so all of them stay in the record whatever comes next.

## Tests

- `tests/test_report_check.py::test_most_labelled_sentences_are_settled` is green since `d56154a`. Its bar is still 70%.
- The help command's 150 ms limit is measured as installed (81 ms here). It failed on this laptop because `PYTHONDONTWRITEBYTECODE=1` is set, so the source was compiled at every start.
- GitHub runs everything on the draft pull request (https://github.com/praneshrajan07-bit/Argus/pull/1): the whole suite on four Python versions with and without Z3, coverage, every planted fault, every journey, and the promises with the page in a real Chrome. Read its state with the `ccd_pr` tools. Its minutes are limited, so push in batches.
- A planted fault whose quick test does not notice it falls back to the whole suite and times out on GitHub ("INCOMPETENT"). Give it a test that notices at once.

## Things learned the hard way

- **A question can be a trap.** "Are these amounts coming in or going out?" was asked about a file that held both. Whatever was answered, marks came out wrong. Before asking, look whether another column already says it, and say what to do when no answer is right.
- **Read what stays green after changing one fact, in every new set.** It found "five deposits at Millbrook" in an exam that had shown no false green: a check was counted among the cash the sentence spoke of.
- A script that runs `gh` as another account must read the active one from `gh config get user`, not from the network.

- **Random accounts with separately computed truth find what written sentences do not.** `tests/test_report_oracle.py` makes accounts and sentences and works out the truth without the checker. It found "The largest deposit was $29,700" (three of $9,900 tied), "the customer received a wire" when it went out, "the only wire over $30,000" when there were two. After every new form, add it there with its false twin, then run many seeds.
- **What was said before may only make a mark more careful, never greener**, unless the sentence plainly points back ("these", "they", "the three").
- A reading nobody can mean must not count: it excused wrong figures in 22 labelled sentences.
- The browser stores files marked immutable. A damaged one comes back on every retry unless the retry asks past the store (`cache: "reload"`).
- `git worktree prune` also clears entries of others. Remove your own copies by name.
- On this computer several GitHub accounts are signed in and another session switches between them. "Repository not found" means the wrong one is active: check `gh api user`.

- A sentence is read by a grammar that must account for every word. An earlier version matched facts loosely: it confirmed 5 of 40 true sentences and gave a false green.
- After any change to the checker, run `scripts/score_report_check.py` (seconds) and then `tools/mutate.py` on several sets. Reading what stays green after one changed fact found four real mistakes on the last day of the first session and six in the second.
- Also read which sentences are green on an account they were not written for. That found "the balance never exceeded $21,000" confirmed in a file without balances.
- What a word table accepts without turning it into a condition becomes a false green. Every new form needs traps of its own.
- What stands after a comma describes a set and does not choose it ("the last purchase, posted on August 10").
- Pyodide must be 0.29.3. Version 314.0.2 aborts on `cryptography`.
- Tests that seal a draft with filler prose now fail, correctly. Use `with_proven_text` from `tests/proven_text.py` when the test is about something else.
- Several tests, and the mutation gate, pin exact source lines and exact phrases. If one fails after an edit, read why it pins them.
- `ruff --fix` rewraps import lines, so edits by exact text can miss.
- The repository also has old remotes (`argus137`, `old-origin`). Push only to `origin`.

- **A file can hold other people's transactions.** "There were 10 transactions" turned green because ten people had one each. Every sentence is now judged twice, on the customer's own transactions and on all of them (`_settle_whose` in `report_check.py`).
- Chrome refuses a script or style beside a page opened from disk once the page pins its hash. Exported pages were never checked at all until they became one file.
- The practice files all wrote `$`. "USD 303,588.57" broke for a day until GitHub's older tests caught it. Titles ("Mr. Smith") were unread until FinCEN's own sample was tried.
- What failed most in exam 3 was not wording but columns: a `Channel` column that hid the wires, a customer's name repeated on every row.
- A dedicated worker takes its security policy from its own response. `import()` in it bypasses a replaced `fetch`.
- OneDrive sometimes holds a file for a moment. Write again after half a second.

## Setting up on a new computer

Everything needed is in the branch. From a fresh clone (Windows, Python 3.11 or newer):

```powershell
git clone --branch check-any-report https://github.com/praneshrajan07-bit/Argus.git
cd Argus
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev,sidecar,smt]"
git config core.hooksPath .githooks
.venv\Scripts\python.exe scripts\score_report_check.py --workers 3
```

- For the web part: `npm ci` in `web/`.
- `lxml` is in the `dev` extra: the tests use it to hold the filing against FinCEN's official schema. The package itself does not need it.
- The folder name holds an `&`, which breaks `npx` on Windows. Call the tools directly: `node node_modules/typescript/bin/tsc --noEmit`, `node node_modules/vite/bin/vite.js build`.
- To push, sign in to GitHub as `praneshrajan07-bit` (`gh auth login`).
- Paths in `SESSION_NOTES.md` that start with `C:\Users\Pranesh\AppData` or `/tmp` point to the old computer's temp folder. What was worth keeping from there is in this folder.

## Before the repository ever becomes public

This folder is in git so that the work can continue anywhere. It holds private working notes and Pranesh's own request. Deleting it in a later commit does not remove it from the history. So before the repository is made public, either publish a new repository without this history, or decide that these notes may be read by anyone. Raise this with Pranesh in the final account.

When the work is finished, delete this folder and its lines in `.gitignore`.
