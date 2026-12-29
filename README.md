# ARGUS

**Check a suspicious activity report against the bank's own records, before you sign it.**

ARGUS reads the report and the account's transactions, and compares them statement by statement. It is for the person whose name goes on the report: a compliance officer or quality reviewer who gets a draft from an analyst or from an AI.

- **Wrong:** the records show something else. ARGUS says what, and in which rows.
- **Agrees:** the records show exactly this.
- **Needs a person:** the records cannot show it. That includes every sentence ARGUS does not fully understand. It never guesses.

> **Is the report written by an AI, or about another table than a bank account?** Then look at [argus-check](argus-check): a second,
> smaller program without dependencies. The AI writes in sentences that have one meaning, each is proven against the table, and
> the page says what no program can know, for you to confirm.

## Try it

You need Python 3.11 or newer.

```bash
pip install -e .
argus verify tests/fixtures/newcomer/report.txt --ledger tests/fixtures/newcomer/statement.csv
```

```text
WRONG (3)
   6  In total, seven cash deposits were made in June 2003.
      "seven cash deposits": Your records show 6 cash deposits in June 2003 (rows 3, 4,
      7, 8, 10, 12).
```

It names the other two just as plainly: a deposit of $9,300 that was $9,800, and a check dated June 18 that was paid on June 13.

The report can be text or Word. The records can be a bank statement or a table, as CSV or Excel, as the bank exports it. When a file can be read in two ways, ARGUS asks one plain question.

**In the browser:** the page opens on FinCEN's own sample report, already marked. Change a number and it turns red as you type. Then open your own files, settle what is open, and sign. The check runs inside the tab. Each release puts the page online: [open it](https://happy-bush-0a59ea60f.5.azurestaticapps.net). To run it on your computer you also need Node 24:

```bash
python scripts/build_browser_engine.py
cd web && npm ci && npm run build && cd ..
python scripts/serve_public_page.py
```

From Python: `argus_verify.check_report("report.docx", "statement.csv")`. For AI agents and other systems: `argus serve --mcp-stdio` and `POST /v1/report/check`.

## What it promises

Each promise has a command that proves it, and all of them run before every release. Remove a proof and the release stops: [PROMISES.md](PROMISES.md).

1. It takes your report and statement as they are, and finds the planted mistakes in the example above. [P1](PROMISES.md#p1)
2. On every labelled sentence in this repository, it marks nothing untrue or unprovable as agreeing, and nothing true as wrong. [P2](PROMISES.md#p2)
3. How well it does on sentences it has never met is published, good or bad: see below. [P3](PROMISES.md#p3)
4. The same report and records always give the same result. No AI takes part in the check. [P4](PROMISES.md#p4)
5. It finds numbers that cannot be right even without any records, in the reports FinCEN itself teaches with. [P5](PROMISES.md#p5)
6. In the browser, nothing you open is sent anywhere, and the page works without a network after the first visit. [P6](PROMISES.md#p6)
7. An open statement blocks signing, and one changed byte in a sealed file is noticed. [P7](PROMISES.md#p7)
8. A FinCEN filing is called ready only when it passes FinCEN's schema and nothing required is missing. [P8](PROMISES.md#p8)
9. Only cash is called structuring. [P9](PROMISES.md#p9)

## How good is it, really

Eight times, AI helpers who were told not to look at this project wrote new accounts with labelled sentences, and ARGUS was scored once on each before anything was changed. The latest round, 120 true and 150 untrue or unprovable sentences: <!-- latest-round -->**68 true ones confirmed, 2 wrongly marked wrong, none of the others confirmed**<!-- /latest-round -->.

It has not passed its own bar in any round: at least 72 confirmed, at most 2 marked wrong, none of the others confirmed. Expect it to leave about four true sentences in ten for you to compare. Sentences that depend on the one before them ("These deposits totaled ...") are harder: in the latest round of whole paragraphs it confirmed 51 of 84 true ones, marked one of them wrong, and confirmed none of the 77 others.

The round before that went worse, because of one file: 66 confirmed, 10 marked wrong, and **2 false ones confirmed**. A column named `DC_IND` said which amounts came in and which went out. ARGUS did not know the name, and asked a question that had no right answer. That is fixed. Still, look at the In and Out columns it shows before you trust a mark.

The exams do not find everything. At the version before, a test user (an AI helper, not a person) wrote cunning sentences about their own statement and got **seven false ones marked as agreeing**: "The customer sent only one wire", after a sentence about one day, was checked against that day alone. The cause is fixed and the seven are tests now. Another one, two versions later, got **three false percentages marked as agreeing** (37.7 percent where it was 38.1) and four true sums marked wrong. Those are fixed and tests too. So read what is green too, above all where it says "only", "all", "percent" or "in total". All rounds: [tests/fixtures/README.md](tests/fixtures/README.md#practice-and-exams).

## What it does not do

- It does not decide whether to file, and it does not judge whether the report leaves something important out. It only lists transactions the report never mentions.
- It reads English, and one account at a time.
- It has not been used by a real bank, and its filing has not been sent to FinCEN's test system.
- A seal shows that a file was not changed. It does not prove who typed a name.
- The goAML export for other countries is a draft that no authority has accepted.
- All sample people, firms and accounts are invented or published by FinCEN.

## The rest

What it is ready for, what is unproven and what only people can settle: [docs/STATUS.md](docs/STATUS.md). For whoever changes the checker: [docs/CHECKER_NOTES.md](docs/CHECKER_NOTES.md).

The repository also holds a verifier for structured cases, policy checks, reconciliation tools and an operator's console: [docs/MODULES.md](docs/MODULES.md). Security reports: [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

Licence: [Apache-2.0](LICENSE).
