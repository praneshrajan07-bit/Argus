# The final account

Written on 26 December 2026, as section 7 of the mandate asks. Everything below was checked again in this session unless it says otherwise. "Helper" always means a fresh AI helper that had not seen the project. None of them was a person.

## Is it ready?

| For whom, and for what | Answer |
|---|---|
| A reviewer who wants a second pair of eyes on a report they read themselves | **Yes, to try**, on invented or already public reports. It finds wrong amounts, dates, counts, names and totals in seconds, and says what it could not check |
| A reviewer who signs because everything is green | **No.** It never passed its own bar for new sentences, and helpers twice found false sentences marked as agreeing |
| A bank, with real records | **Not yet.** No bank has used it, no lawyer or examiner has looked at it, and FinCEN's own test system has not seen its filing |
| The public | **Not yet.** The page works on this computer and in GitHub's tests. It is not online, and the package is not published. Both are your decision |

## Scorecard, weakest first

| Standard | At the start | At the end | What shows it, and how to repeat it | |
|---|---|---|---|---|
| A real problem | Right problem, wrong law: wires were called cash structuring | The law is right, and FinCEN's own teaching reports contain the mistakes it looks for. Nobody who does this work has said they want it | `python scripts/verify_promises.py --only P5,P9`. For people: `docs/REVIEWER_TEST.md` | Law: shown. Demand: **not shown** |
| Substance | It answered `VERIFIED` to "a convicted drug trafficker who launders cartel money" | Every sentence is compared by running code. New sentences: @@EXAM@@ | `python scripts/score_report_check.py`; the table in `tests/fixtures/README.md` | Shown, and **below its bar** |
| Feasibility | Strongest: all tests green, both sites up. Licence text altered | Tests green with one job to confirm (see "Unfinished"), licence text restored, FinCEN's schema passed with 0 errors (6 before). No price, no buyer, no legal review | Draft pull request 1 on GitHub | Technical part shown, the rest **not shown** |
| End to end | A helper could not do the one job with two ordinary files | The same helper test, word for word: first result in about a minute, all three mistakes found, "yes" to using it again. From nothing it still needs Python, and Node for the page, because nothing is published | `newcomer_before.md`, `newcomer_after.md` | Shown with helpers, not with people |
| Innovation | Real, claimed in the wrong place | It checks any English report against an ordinary statement, lists what it could not check, and runs without sending anything. I found nobody else who does all three; that is a search, not a proof | Cut the network and check a report: `node web/scripts/try_the_page.mjs network` | Working: shown. "Nobody else": **estimated** |
| Completeness | Many stand-ins on the public page | No typed-in figures and no dead controls. What is a draft says so | `node web/scripts/try_the_page.mjs control` presses all 56 | Shown |
| Design | The first screen did not say what it was for; the phone menu vanished | It opens on a finished example. Three helpers opened it cold and said what it is for. It works on a phone, on a bad connection, and in two tabs, and asks before it replaces your work | `node web/scripts/try_the_page.mjs` | Shown with helpers, not with people |

## One row per promise

| Promise | Standing |
|---|---|
| P1 It takes your files as they are and finds the planted mistakes | Kept. A helper's Excel file was still refused for its "Closing balance:" line this week; corrected |
| P2 Nothing untrue agrees and nothing true is wrong, on every labelled sentence here | Kept, on sentences it has already learned from. It says nothing about new ones |
| P3 How well it does on new sentences is published, good or bad | Kept. The figures miss the bar, and the README says so |
| P4 The same report and records give the same result, and no AI takes part | Kept |
| P5 It finds impossible numbers in FinCEN's own teaching reports | Kept: 7 of 7, and none in the other samples |
| P6 In the browser nothing is sent, and it works without a network | Kept here. @@P6@@ |
| P7 An open statement blocks signing, and one changed byte is noticed | Kept |
| P8 "Ready" only when FinCEN's schema passes and nothing is missing | Kept. FinCEN itself has not confirmed it |
| P9 Only cash is called structuring | Kept |
| Old: "VERIFIED" over a whole report | Taken back |
| Old: 38 caught and 42 cleared; green "Ready" and "9/9" badges | Taken back: nobody had measured them |
| Old: "Zero false alarms on messy real KYC" | Taken back: the 80 cases are invented |
| Old: a goAML file ready for foreign authorities | Corrected: a draft that no authority has accepted |

## Every change

**The checker.** New: it reads a report sentence by sentence and marks each one as agreeing with the records, contradicting them, or needing a person. A word it does not know always sends the sentence to a person. It understands that a sentence can depend on the one before it, and what was said before can only make a mark more careful. It finds reports that contradict themselves without any records. It keeps the customer's transactions apart from other people's in the same file.

**Files.** Text and Word reports, CSV and Excel records, in the layouts banks export, with one plain question when a column or date can be read two ways. Lines above and below the table are understood.

**Where it can be used.** The command `argus verify report.docx --ledger statement.csv`, Python (`check_report`), an AI agent's tool, a server address, and the page.

**The page.** New front page: the example is marked before anything is loaded, a changed number turns red while you type, own files, settling, signing, a review sheet, a sealed file and a FinCEN filing file. It keeps work on the device until it is deleted, survives a broken connection, and works without one.

**The law and the filing.** Only cash can be structured. The filing passes FinCEN's published schema and is called ready only when nothing required is missing. An exported page that was edited turns red.

**Small ones.** One version number everywhere. The licence text is the true one again. A deposit "from the customer" is money coming in. "1 cash transaction" instead of "1 cash". A refusal to sign names the statement. An emptied report can be brought back. Reasons name the person, branch and rows they speak of.

**Existing checks I changed, each because it was wrong or had to move:** the deployment check expects 11 agent tools instead of 10, because one was added. One test sentence said "wire" where its own record said cash. Planted faults that point at exact lines were pointed at the new lines. The test for "another year" became stricter. No bar was lowered and no expected result was edited to pass.

**Taken out:** the page's three typed-in cases, its figures and badges, and a second copy of the server settings, which the export writes itself. No other file was deleted; everything else is kept behind the front, described in `docs/MODULES.md`.

**Preserved:** the sealed evidence file and its offline check, exact decimal arithmetic, no AI inside the checking, four dependencies, every existing command and Python call, the test gates, key custody and rollback.

## Unfinished, unproven, or worse than before

- @@BAR@@
- **Stage 8 did not end the way the plan wanted.** It asks for two rounds in a row that find nothing worth fixing. Every round found something.
- **Four true sentences in ten still go to a person.** That is work it does not save.
- **It cannot tell what is missing.** It lists transactions the report never mentions, and does not judge whether they matter.
- **Worse than before:** the first visit to the page downloads 12 MB. The checker is about 11,000 lines of Python that have to be looked after. The branch is large: 49 commits.
- **Not run by me:** the whole test suite, coverage and the full round of planted faults on this laptop, on your instruction. GitHub runs them. The rollback was not tried.
- A first visit in a private window, Safari and Firefox were not tried. Only Chrome was.

## What only real people can settle

1. Whether reviewers want it, trust it rightly, and come back. Five of them, 30 minutes each: `docs/REVIEWER_TEST.md`.
2. Whether FinCEN's test system accepts the filing. It needs a registration only a filing institution can make.
3. Whether a bank would open its records in a browser page, and what its lawyers ask first.
4. What anybody would pay.

## What you need to decide

1. **Merging.** A green `main` puts the software into production by itself, so I did not merge.
2. **Before the repository becomes public:** this folder, with your request and private notes, is in the history. Either publish a new repository without the history, or accept that they can be read.
3. **A report that lists six deposits and then says "seven".** ARGUS could mark that without records. An existing test says a report like this shows no contradiction without records, so I took the rule out again. If you agree with the rule, the test has to change.
4. **`COMMERCIAL-LICENSE.md`** describes paid modules that I could not find in the code. Correct it or remove it.
5. **The patent.** NICE Actimize holds one on AI checking such reports (US 12536544 B2). ARGUS uses no AI for this, but a lawyer should look before you sell it.

## Two things I did that you should know of

- I signed the GitHub command line on this computer in to `praneshrajan07-bit`, with the code you entered. To take that back: GitHub, Settings, Applications.
- Cleaning up my own copies of the project also removed Git's note about another copy, `exciting-hellman`, whose folder no longer existed. Its branch and commit are untouched.

## The pitch

> Somebody has to sign every suspicious activity report. More and more of them are drafted by software, and the signer has minutes. ARGUS compares the draft with the bank's own records, sentence by sentence. It marks what is wrong and shows the rows. It marks what agrees. And it says plainly what it could not check, so that a person does. It runs on your own computer, and nothing leaves it.

Each sentence can be shown: the first two are the problem and need a real reviewer to confirm them; the others are the demonstration.

## The demonstration (three minutes)

1. Open the page. The sample is already marked: "3 statements are wrong". Point at one, and at the lit rows beside it.
2. Correct the number. It turns green while you type. Change it back.
3. Open the invented report and statement from `tests/fixtures/newcomer_excel/`. Four mistakes turn red.
4. Type "The customer is a drug trafficker." It is not green. It asks for a name and where the evidence is. Try to sign: it refuses and says why.
5. Switch off the network. Change a number. It still works.
6. Say what it does not do: it leaves about four true sentences in ten to you, it cannot tell what is missing, and no bank has used it.

## What the mandate did not ask

**It asks what a stranger believes, not what happens when they believe too much.** The most dangerous user is a satisfied one. After ten correct greens, nobody reads the eleventh. A tool that is right most of the time can make a signer worse than no tool. So what counts is not how much is green but whether people still read, and I cannot measure that. That is why the reviewers' script stops the project if anybody signs because it was green, why the page says that the records cannot show what is missing, and why every open statement needs a name.

**It did not ask who carries the blame.** The name on the review sheet is the signer's, and ARGUS says so. Whether a bank may rely on such a check at all is a question for its lawyers and examiners. No test here answers it.
