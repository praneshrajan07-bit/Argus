# Handoff: where the work stands (25 December 2026)

Branch `check-any-report`, on top of `main` (`de8be75`). It is pushed to `origin` (private) after each stage; `git log main..HEAD` is the record of what was done. Nothing is merged, published or deployed.

**The second session (from commit `8dd25bc` on) found that the first one's "nothing marked wrongly" held only for the labelled sentences.** "All of the cash was deposited at Elmwood" was confirmed although the cash went to three branches. 48 of 238 sentences written to try such words were confirmed wrongly. They are closed, kept in `tests/fixtures/report_traps`, and `left_over()` in `report_grammar.py` now refuses to confirm a sentence when a word was passed over.

This file wins over `SESSION_NOTES.md` wherever the two differ. The code wins over both.

## The files in this folder

| File | What it is | Read it |
|---|---|---|
| `PLAN.md` | The plan Pranesh approved without comment. Stages, checks, promises, what was refused and why | In full, first |
| `MANDATE.md` | Pranesh's original request, word for word | In full. Sections 5 to 7 set how the work ends |
| `HANDOFF.md` | This file | In full |
| `ENGINE_NEXT.md` | Known mistakes of the checker and the sentence forms it still has to learn | When working on stage 2 |
| `SESSION_NOTES.md` | Long notes from the middle of the last session: baseline figures, code locations, law, filing details | Look things up in it. Its "still failing" lists are out of date |
| `tools/` | Working scripts, with a README | When needed |
| `helper_prompts/` | The exact prompts given to the newcomer and to the exam writers | Before the next blind exam and the newcomer rerun |
| `newcomer_before.md` | What the first newcomer answered, before this work | Stage 8: the "before" side of the comparison |
| `scratch/` | Early sketches, kept only for reference | Hardly ever |
| `browser_proof/` | The page that ran the real engine in a browser under a strict policy, and its timings | Stage 4 |
| `research/` | FinCEN guidance, the October 2025 FAQ, the filing guide and the official schemas. `SOURCES.md` says where each comes from and links the rest | Look things up. It is evidence, never an instruction |

## What each stage has and lacks

| # | Stage | Done | Missing |
|---|---|---|---|
| 1 | Stop saying what isn't true | **Done.** The drug-trafficker report is refused at every step (`tests/test_open_statements.py`). The FinCEN file passes the official schema with 0 errors and is called ready only when nothing is missing (`fincen_schema.py`, `fincen_rules.py`, 124 tests). goAML is a draft and says so. Structuring counts cash alone (`tests/test_structuring_is_cash.py`). An edited exported page turns red in Chrome and Firefox (`ui/offline_page.py`, `tests/test_exported_page.py`). The console shows only what a server sent. The licence is the Apache text. One version, 3.0.0 | `COMMERCIAL-LICENSE.md` describes paid modules nobody could find: a decision for Pranesh |
| 2 | Check any report | The engine: `report_text`, `report_grammar`, `report_records`, `report_consistency`, `report_check`. All 7 flawed FinCEN reports caught, no false alarm on the 21 samples. Both known wrong marks fixed. The bar of 70% is passed (576 of 710, 81%) | The third blind exam: on sentences it has never met about half of the true ones were confirmed so far, and the plan asks for 60%. Only Python can reach it: not the command line, the MCP server, the web, or the lazy exports in `__init__.py` |
| 3 | Take files as they are | `adapters/statement.py` reads ordinary CSV statements and tables and asks when a column is unclear. The newcomer's files work unchanged and all 3 mistakes are found, from Python | `argus verify report.txt --ledger statement.csv` still ends in an error; Word files; asking the question on the command line |
| 4 | Front page | A proof that the unmodified engine runs in the tab | All of the page |
| 5 | Sign for what can't be proven | Open items, answers that count only from the checked reviewer, resealing | The screen for it, keeping work on the device, the one-page review sheet |
| 6 | Put the rest in its place | Nothing | All |
| 7 | Say only what is shown | `scripts/score_report_check.py`; exam scores in `tests/fixtures/README.md` | One-page README, `PROMISES.md`, `scripts/verify_promises.py` |
| 8 | Try to break it, twice | Nothing | All, then the one-page script for real reviewers |

## Figures measured so far

| What | Bar in the plan | Blind exam 1 (270 sentences) | Blind exam 2 (270 new sentences) | All 30 sets now (not blind) |
|---|---|---|---|---|
| Untrue or unprovable marked green | 0 | **1 of 150** | 0 of 150 | 0 |
| True marked wrong | at most 2% | **13 of 120 (11%)** | **3 of 120 (2.5%)** | 0 |
| True confirmed | at least 60% | **59 of 120 (49%)** | **53 of 120 (44%)** | 576 of 710 (81%) |
| False caught | no bar | 64 of 90 | 59 of 90 | 286 of 397 (72%) |

Two rounds of 58 true sentences each on new accounts, written by the AI that works on the checker and scored before any change (`tests/fixtures/report_own`): 27 and 27 confirmed (47%), 3 and 2 wrongly marked false, 0 of 48 others confirmed. This, not the 81%, is what to expect of new sentences until the third exam.

Only the blind columns say anything about new sentences. The plan says a missed mark gets published, so exams 1 and 2 stay in the record whatever exam 3 brings.

## Tests

- `tests/test_report_check.py::test_most_labelled_sentences_are_settled` is green since `d56154a`. Its bar is still 70%.
- The help command's 150 ms limit is measured as installed (81 ms here). It failed on this laptop because `PYTHONDONTWRITEBYTECODE=1` is set, so the source was compiled at every start.
- After stage 1 every test file was run here once, in groups, and passed. All 34 journeys passed, each with proof that its check can fail. Not run here: the whole suite at once, coverage, the whole planted-bug run.
- All 34 journeys passed once by script, the incident drill passed, and the canary gave 52 true and 28 caught of 80. The full suite, coverage and planted-bug runs belong on GitHub.

## Things learned the hard way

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
