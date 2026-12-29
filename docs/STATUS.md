# Where ARGUS stands

As of 26 December 2026, version 3.0.0. "Helper" below means a fresh AI helper that was told not to look at the project. **No person who does this work has used ARGUS yet.**

## Is it ready?

| For whom, and for what | Answer |
|---|---|
| A reviewer who wants a second pair of eyes on a report they have read themselves | **Yes, to try**, on invented or already public reports. It finds wrong amounts, dates, counts, names and totals in seconds, and says what it could not check |
| A reviewer who signs because everything is green | **No.** It has not passed its own bar for new sentences, and false statements were marked as agreeing in several tests. Those are fixed; there will be others |
| A bank, with real records | **Not yet.** No bank has used it, no lawyer or examiner has looked at it, and its filing has not been through FinCEN's own test system |

## How good is it on sentences it has never seen?

Eight times, helpers wrote new accounts with 120 true sentences and 150 that were false or could not be shown. ARGUS was scored once on each set before anything was changed. The bar was at least 72 true ones confirmed, at most 2 marked wrong, and none of the others confirmed. **No round passed.**

| Round | True ones confirmed | True ones marked wrong | False or unprovable ones confirmed |
|---|---|---|---|
| 1 | 59 | 13 | **1** |
| 2 | 53 | 3 | 0 |
| 3 | 48 | 5 | 0 |
| 4 | 69 | 4 | 0 |
| 5 | 79 | 3 | 0 |
| 6 | 71 | 2 | 0 |
| 7 | 66 | 10 | **2** |
| 8 | 68 | 2 | 0 |

- The files, the versions and the rounds on whole paragraphs are in [tests/fixtures/README.md](../tests/fixtures/README.md#practice-and-exams). How to repeat a round: [BLIND_EXAMS.md](BLIND_EXAMS.md).
- The rounds were not perfectly blind. A helper starts with the project's `CLAUDE.md` and recent commit titles in view, and an AI wrote the exams that an AI's work was tested with.
- The exams do not find everything. Two helpers who brought their own files, and changing single facts in confirmed sentences, found false green marks that no exam had shown.

## What it does not do

- About four true sentences in ten still go to a person. That is work it does not save.
- It cannot tell whether something important is missing. It lists the transactions the report never mentions, and does not judge whether they matter.
- It does not decide whether to file.
- The first visit to the page downloads 12 MB. The whole page test runs in Chrome; in Microsoft Edge only signing and working without a network were tried. Safari and Firefox were not.
- The release can roll the server back by itself. That was not tried for this version.

## What only people can settle

1. Whether reviewers want it, trust it rightly and come back: [REVIEWER_TEST.md](REVIEWER_TEST.md), 30 minutes each with five of them.
2. Whether FinCEN's test system accepts the filing. Only a filing institution can register for it.
3. Whether a bank would open its records in a browser page, and what its lawyers ask first.

The most dangerous user is a satisfied one: after ten correct green marks, nobody reads the eleventh. So the reviewers' test counts it as a failure when anybody signs because it was green.

## What changed for people who used it before

- `argus verify` on a case can end with code 3: a person is needed. A script that expects only 0 or 1 has to be adapted.
- A draft whose sentences nobody has proven is no longer sealed without somebody answering for them. Before, it was, even with a false accusation in it.
- Only cash is called structuring. The rule `BSA-UBO-SPLIT-STRUCTURING` is now `BSA-UBO-SPLIT-AMOUNTS`, and a report that names structuring without citing cash is refused.
- `GOAML_SUBMISSION_READY` is gone. A goAML file is a draft that no authority has accepted.
- A FinCEN filing follows FinCEN's published schema. Every filing written by earlier versions was refused by it.
- An exported page is one file, without an `assets` folder, and turns red when it was edited.

Sealed files keep their format, so old ones still open.

## A second program: argus-check

Since 26 December 2026 there is [argus-check](../argus-check), on the branch `argus-check`. It turns the task round: it does not try to
understand whatever somebody wrote, but has the writer, an AI by now, say facts in 40 forms of sentences that have one meaning
each. It works for any table, has no dependencies, and shares no code with ARGUS 3.0, which is unchanged beside it.

Read [NORTH_STAR.md](../argus-check/NORTH_STAR.md) first (why, and what became of each leap), then
[EVIDENCE.md](../argus-check/EVIDENCE.md) (what was measured, what attackers found, what failed). What comes next is not code: it is
[five conversations with people who sign reports](../argus-check/TRY_WITH_PEOPLE.md).
