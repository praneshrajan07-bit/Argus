# ARGUS: what I found, and what I propose to build

## Context

You asked for a written opening, then a stop. Nothing in your project has changed: I tried everything in throwaway copies on 25 December 2026. Your intent was still the blank template, so the next paragraph is my reading of it. Correct it if it is wrong.

**ARGUS checks a suspicious activity report against the bank's own records before a person signs it.** It is for the person whose name goes on the report: a compliance officer or quality reviewer at a US bank, credit union or fintech, reading a draft that an analyst or an AI wrote. As far as I can tell, without it they compare by hand, or rely on the vendor whose AI wrote the draft to check it too.

It must never:
1. show a green mark on a statement it has not checked;
2. call a report ready that FinCEN would reject;
3. send a customer's data anywhere.

Today it breaks the first two.

## Three findings decide the plan

**It approves lies.** I changed ARGUS's own sample report to say "The customer is a convicted drug trafficker who launders cartel money through the bank." ARGUS answered `VERIFIED`, sealed it, took the approval, showed `SEALED & SIGNED` in green, and wrote a filing stamped ready to submit. Of 26 sentences that the records contradict or cannot support, 20 passed with no warning.

**A newcomer cannot do the one job.** I gave a fresh AI helper (not a person, and it had seen your project notes) the product, a report with three planted mistakes, and an ordinary bank statement. ARGUS refused both files. After the helper wrote its own converter and retyped the report as data, ARGUS found the wrong numbers. But it also printed `VERIFIED` for a version that still said "seven cash deposits" when there were six. The helper would not use it again tomorrow. Its first wish: one command that takes both files as they are.

**The problem is real, and anyone can check it.** FinCEN teaches banks to write these with model reports. I read the 14 in its 2003 guide and on its current page. In 7 of them, numbers cannot be right as written. On the [current page](https://www.fincen.gov/resources/sar/sar-narratives-best-practices/), eight deposits of at most $9,900 each add up to $88,400. ARGUS has no check for this today. A rough sketch I wrote found all seven, with two false alarms still to fix.

## Where it stands, weakest first

| Standard | Today | How I know |
|---|---|---|
| End to end | Fails | The repository is private and nothing is published, so a stranger only gets a showcase whose main buttons are disabled. With the code in hand, see the newcomer above |
| Substance | Fails at the centre, strong around it | The report check is above. Around it, exact sums, tamper detection, truncated database queries and contradictory bank rules were all caught when I tried them |
| A real problem | Right problem, wrong law | The main demo calls $9,500 *wires* illegal cash structuring. The [regulation](https://www.law.cornell.edu/cfr/text/31/1010.100) says a wire is not a currency transaction, and [FinCEN](https://www.fincen.gov/system/files/2025-10/SAR-FAQs-October-2025.pdf) says amounts near $10,000 do not by themselves require a report. I found no evidence of a user yet |
| Completeness | Many stand-ins | Listed below. A case I made vanished when the local server restarted, with no warning |
| Design | Made for its author | The first screen does not say what it is for. On a phone the menu disappears. On a running server, one unconfirmed click on the first screen freezes everything |
| Innovation | Real, but claimed in the wrong place | Others already rule-check AI drafts (see "refused"). I found nobody who checks *any* text, lists what could not be checked, and runs offline |
| Feasibility | Strongest | All 10 automated test jobs are green and both live sites answer. A rollback is built in, which I did not run. But the licence text was altered |

## What only stands in for the real thing

- The public page shows three typed-in cases. Its scoreboard says 38 caught and 42 cleared; the real test gives 28 and 52. Green "Ready" and "9/9" badges show with nothing running.
- The "Autonomous AI" studio runs a fixed program by default, not an AI.
- "Zero false alarms on messy real KYC": the 80 cases are invented.
- Ready-made imports for Unit21, Sardine and others cite no source for their column names.

## What must be preserved

The sealed evidence file and its offline check. Exact decimal arithmetic. No AI inside the checking. Only four dependencies. Every existing command and Python call. The test gates, key custody and rollback.

## What I would build

One job in front, finished. Everything else stays in the code, behind it. Each stage is committed on its own branch and has a check that can fail.

| # | Stage | The check that could fail |
|---|---|---|
| 1 | **Stop saying what isn't true.** Unchecked text never sits under a green verdict. "Ready" means FinCEN's official format and the written rejection rules that apply. An edited exported page turns red. Structuring means cash; near-$10,000 wires become a question for a person. False badges go, the true licence text returns, one version number | The drug-trafficker report is refused at every step. Our filing passes the official schema with 0 errors (today 6), and a broken one fails. An edited page shows red in a real browser |
| 2 | **Check any report, sentence by sentence:** matches the records, contradicts them, or needs a person. Also finds a report that contradicts itself, with no records at all. One engine for the command line, Python, AI agents and the web | All 7 FinCEN reports caught, 0 false alarms across its 21 published samples. On 150+ sentences from helpers who never see the rules: 0 unsupported ones marked green, at most 2% of true ones marked wrong, at least 60% of checkable true ones confirmed. A missed mark gets published, not hidden |
| 3 | **Take your files as they are.** Ordinary bank statements and simple tables; pasted text or Word reports. One plain question when a column is unclear | The newcomer's two files work unchanged, and all three mistakes are found |
| 4 | **A front page anyone can try.** It opens on FinCEN's own sample, marked up. Change a number and it turns red as you type. Then drop in your own files. The real engine runs inside the browser tab, so nothing is uploaded | A fresh helper gets a result within 3 minutes and can say what it is for. It works with the network cut, on a phone, and shows the finished example first on a slow connection |
| 5 | **Sign for what can't be proven.** Each open sentence needs a name and where the evidence is. Then a sealed file, a one-page review sheet and a filing file. Work stays on the device until cleared | Close and reopen: nothing lost. Change one byte: it fails. An open sentence blocks signing |
| 6 | **Put the rest in its place.** The five-screen workbench becomes an operator's console, only with a running server. The goAML export (used outside the US) leaves the front, marked as a draft no authority accepts | A test presses every control on the public page, and each one does something |
| 7 | **Say only what is shown.** A one-page README that states its limits. Every promise tied to a command that runs on each release | Remove one promise's proof and the release check fails |
| 8 | **Try to break it, twice.** Fresh helpers, wrong files, two at once, poor connection. Then a one-page test script for real reviewers | I stop when two rounds in a row find nothing worth fixing |

**The riskiest part already works.** The unmodified ARGUS engine ran in a real browser under a strict security policy: ready in about 5 seconds on each of three visits, then 6 to 8 ms per repeat check. A filing I built by hand passed FinCEN's schema with 0 errors. A first visit would download about 8 MB.

**What no helper can settle:** whether real reviewers would use it every day, and whether FinCEN's own test system accepts the file. I leave you a script for the first. The second needs a registration only you can make.

## What I refused, and why

- **An AI judge for the sentences.** It would cover more, but could not be repeated or proven.
- **A Word add-in.** Probably the best long-term home, but it needs Microsoft's store. After the engine is proven.
- **A JavaScript copy of the engine.** Two engines would drift apart.
- **More cryptography, payment rails or screens.** None of the failures are there.
- **Deleting the other modules.** They have tests, and do no harm once off the front.
- **Saying "first" or "only".** Hummingbird offers AI-based [narrative validation](https://www.hummingbird.co/resources/using-ai-to-generate-sar-narratives). NICE Actimize holds a [patent](https://patents.google.com/patent/US12536544B2/en) on AI checking these narratives, worth a lawyer's look before you sell. Three small open-source projects check their own AI's drafts, and [one of them](https://brandoncandela.github.io/ai-sar-narrative-lab/) explains itself far better than ARGUS does today.

**Why a judge would turn it away today:** it said "verified" over a false accusation; nobody could tell what it was for; and the first two things worth looking up, the law and the filing format, were wrong.

## What I need from you

1. **Is one job in front, with everything else behind it, the right direction?** I recommend yes.
2. **May I push a branch and open a draft pull request?** Your rules let the heavy tests run only on GitHub. A draft deploys nothing. Merging to `main` deploys by itself, so I will not merge.
3. **May the new page allow compiled engine code (`wasm-unsafe-eval`)?** The browser engine needs it. Your ban on `unsafe-eval`, which allows arbitrary script, stays.
4. **Later, only you:** making the repository public, publishing the package, and putting the new page live.

If you approve without comment, I take 1 to 3 as yes and leave 4 alone.

## Every promise I tried

| Promise | Holds? | What I saw |
|---|---|---|
| Installs and runs from a clean copy | Yes | 68 seconds from copy to finished demo |
| Demo in 2 seconds or less | Nearly | 4.9 s the first time, 1.8 to 2.1 s after |
| Every sentence is tied to its transactions | No | Only sentences ARGUS writes itself |
| Free text is audited | Partly | Amounts, some dates and simple directions. It also rejected 4 of 14 true sentences |
| 80 test cases, no misses | Yes, for those 80 | I reran it. The project wrote the cases itself |
| "Ready to submit" FinCEN file | No | 6 errors against the official schema. Its sample tax number is FinCEN's own example of an invalid one |
| "Ready to submit" goAML file | No | 46 errors against Luxembourg's public version of the format |
| Exported page catches later edits | No | I changed a name in one copy and $29,500 to $19,500 in another; both stayed green |
| Sealed file catches edits | Yes | 3 of 3 |
| Catches cut-off database queries | Yes | Reported the 10 rows I left out |
| Rejects contradictory bank rules | Yes | Found the bypass and the rule that can never fire |
| Structuring rule is a legal floor | No | It counts wires; the law covers cash |
| Banks must wrap AI in formal verification | No | The [guidance](https://www.federalreserve.gov/supervisionreg/srletters/SR2602a1.pdf) puts AI outside its scope and asks for suitable controls |
| Reads Unit21, Sardine and other exports | Not shown | No source for the column names; Unit21's documentation needs a login |
| Workbench at `/workbench` | Not from the README | Redirects to an older page; it does open on the live site |
| Live sites | Yes | The server took 36 s to wake |
| Python example | 3 of the 4 lines I tried | The replay line needs a file nobody supplies |
| Ten tools for AI agents | Yes | I listed them; I did not use each one |
| Help in under 150 ms | Not here | 229 ms, 74 of it Python starting |
| 370 planted bugs caught, 34 journeys pass | Yes, on GitHub | Green for this commit; I did not rerun them |
| Apache-2.0 licence | Not exactly | The patent clause was reworded, and GitHub lists it as "Other" |
| One version | No | 1.1.0, v2.8, v2.9 and v3.0 all appear |
| 5-million-row benchmark, cloud cost, stablecoin, travel-rule and quantum features | Not checked by me | Covered by your own tests |

## For the build

**New:** `argus_verify/report_check.py` (the sentence check) and `argus_verify/adapters/statement.py` (ordinary statements), both registered in `MODULE_STRATA` in `scripts/pre_commit_guard.py`; a front page and engine worker in `web/src/`; `PROMISES.md` with `scripts/verify_promises.py`. No sixth command: `argus verify report.txt --ledger statement.csv`.

**Reuse:** `extract_narrative_amounts` in `verifier.py`; `parse_english_number`, `extract_prose_dates` and `audit_prose_directions` in `prose_ast.py`; `CanonicalLedger`; `seal` in `kernel.py`; `web/src/crypto/webcryptoVerifier.ts`.

**Change:**
- Verdicts: `verify_investigation` in `verifier.py`; `ir_compiler.py` line 520, where free notes are printed as if verified; the signing and extraction paths in `bundle.py`.
- Filing: the party builder and validator in `fincen_xml.py`; the ready label in `goaml_xml.py`.
- Law: `_rolling_structuring_stats` and the built-in rules in `policy.py`; `_find_structuring_counterexample` in `completeness.py`; the samples in `demo.py`, `ui/demo_seeds.py` and `web/src/data/showcaseFallback.ts`.
- Surfaces: `ui/assets/inspector.js`, `web/src/App.tsx`, `web/public/staticwebapp.config.json`, `server.py`, `mcp_server.py`, `cli.py`, `README.md`, `LICENSE`.

**Project rules I would change, with the reason:** `tests/test_architecture_invariants.py` forces "370/370", "34/34" and "v2.9" into the README, which keeps it unreadable without proving anything. The promise check replaces it. No other check is weakened.

## How I will verify the whole

1. Run `argus verify report.txt --ledger statement.csv` on the newcomer's own files, from a clean copy.
2. Use the new page in a real browser: edit a number, cut the network, reload, narrow it to a phone, press everything.
3. Validate the filing with FinCEN's official schema beside a known-good sample and a broken one.
4. Run targeted tests here, and the full suite on GitHub through the draft pull request.
5. Repeat today's newcomer test word for word, and report before and after side by side.
