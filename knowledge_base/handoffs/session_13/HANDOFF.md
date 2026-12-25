# Handoff: where the work stands (25 December 2026)

Branch `check-any-report`, four commits on top of `main` (`de8be75`), last commit `b2da3eb`. It is pushed to `origin` (private). There is no pull request yet, and nothing is merged, published or deployed. No tests have run on GitHub for this branch.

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
| 1 | Stop saying what isn't true | An unproven sentence can no longer sit under a green verdict: verify, seal, approval, filing, screen and command line all refuse. 14 tests in `tests/test_open_statements.py` | Everything else in the stage: the FinCEN file still has 6 errors against the official schema; "ready" labels; goAML marked as a draft; structuring counts cash only; an edited exported page turns red; false badges and figures on the static page; true Apache-2.0 text; one version number |
| 2 | Check any report | The engine: `report_text`, `report_grammar`, `report_records`, `report_consistency`, `report_check`. All 7 flawed FinCEN reports caught, no false alarm on the 21 samples | Coverage. Only Python can reach it so far: not the command line, the MCP server, the web, or the lazy exports in `__init__.py` |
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
| True confirmed | at least 60% | **59 of 120 (49%)** | **53 of 120 (44%)** | 481 of 710 (68%) |
| False caught | no bar | 64 of 90 | 59 of 90 | 277 of 397 (70%) |

Only the blind columns say anything about new sentences. The plan says a missed mark gets published, so exams 1 and 2 stay in the record whatever exam 3 brings.

## Tests

- **Red on purpose:** `tests/test_report_check.py::test_most_labelled_sentences_are_settled`. It asks for 70% and gets 68%. Raise the coverage. Do not lower the bar.
- **Red on this laptop, before and after:** `test_layer4…::test_cli_help_strictly_5_mece_verbs_and_sub_150ms_latency`. 230 ms here against 150 ms, about 200 ms before this work. See what GitHub says.
- Every other test file passed at its last run after the verdict gate went in. The last four fixes, in `b2da3eb`, were followed only by the report, statement, open-statement, policy, bundle, repair, journey and architecture tests.
- All 34 journeys passed once by script, the incident drill passed, and the canary gave 52 true and 28 caught of 80. The full suite, coverage and planted-bug runs belong on GitHub.

## Things learned the hard way

- A sentence is read by a grammar that must account for every word. An earlier version matched facts loosely: it confirmed 5 of 40 true sentences and gave a false green.
- After any change to the checker, run `scripts/score_report_check.py` (seconds) and then `tools/mutate.py` on several sets. Reading what stays green after one changed fact found four real mistakes on the last day.
- Pyodide must be 0.29.3. Version 314.0.2 aborts on `cryptography`.
- Tests that seal a draft with filler prose now fail, correctly. Use `with_proven_text` from `tests/proven_text.py` when the test is about something else.
- Several tests, and the mutation gate, pin exact source lines and exact phrases. If one fails after an edit, read why it pins them.
- `ruff --fix` rewraps import lines, so edits by exact text can miss.
- The repository also has old remotes (`argus137`, `old-origin`). Push only to `origin`.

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
- For the filing check, a small environment of its own, so that `lxml` never becomes a dependency of the project: `python -m venv outputs/xsd` and `outputs/xsd/Scripts/python.exe -m pip install lxml`.
- To push, sign in to GitHub as `praneshrajan07-bit` (`gh auth login`).
- Paths in `SESSION_NOTES.md` that start with `C:\Users\Pranesh\AppData` or `/tmp` point to the old computer's temp folder. What was worth keeping from there is in this folder.

## Before the repository ever becomes public

This folder is in git so that the work can continue anywhere. It holds private working notes and Pranesh's own request. Deleting it in a later commit does not remove it from the history. So before the repository is made public, either publish a new repository without this history, or decide that these notes may be read by anyone. Raise this with Pranesh in the final account.

When the work is finished, delete this folder and its lines in `.gitignore`.
