# The checker: known mistakes and what it still has to learn

Find the current list of missed sentences with `tools/open_true.py`, and look at one with `tools/why.py <export.csv> "sentence"`.

Write forms that people use in general, not the practice sentences themselves. Every new form needs the judge to check it; a form that is only skipped becomes a false green.

## Wrong marks to fix first (both reproduced on 25 December 2026)

1. **A payment app's "Cash Out" counts as cash.** In `case16`, "There were no cash withdrawals from the account" is marked wrong. A cash-out to a bank account is a transfer. The words come from `_METHODS` in `adapters/statement.py`. Give it a kind of its own, outside `CASH_KINDS`. A teller "cash out" at a branch is still cash.
2. **A time in its own column is ignored.** `case16` has `Time (UTC)`. Every row gets 00:00, so "at 09:14 UTC" is marked wrong. Read the column, and keep whether the file states a zone.
   - No time in the file: the time is unknown, never midnight.
   - Neither file nor report states a zone (`exam_d5`): compare directly.
   - The file is in UTC and the report states no zone: equal is a match, unequal is for a person.

## Small causes that block many sentences

- The bank's own words compete with the grammar. "Every outgoing wire was over $17,000" stays open because "OUTGOING WIRE FEE" rows also print "outgoing wire". Skip that reading when the grammar knows all the words itself (`_own_words`).
- A single amount with a list of days ("On February 10 and 11, the account wired out a combined $87,750") is refused in `_claim_money`.
- "Cash deposits of $9,400 on March 11 and $9,650 on March 12 were followed by ...": a bare plural with a list should mean the listed rows (`_denoted`).
- "Following a deposit on September 6, withdrawals over the next two days ...": the second time should count from the first event.
- Totals in two currencies in one report.

## Words with the same meaning (rewrite before reading)

running, ledger, account or closing balance: balance · calendar days: days · "inclusive" after dates: nothing · "the sum of $X": $X · "equal to approximately": approximately · "over the period as a whole", "at any time during the period", "covered by the export": the whole period · "from all sources": nothing.

## Forms still missing

| Form | Example |
|---|---|
| Opening and closing | The account opened the period with $3,214.66 and closed it on March 15 with $2,587.43, a net decrease of $627.23 |
| Balance carried on | peaked at $57,354.75 on October 12, and two days later it had fallen to $4,854.75 |
| Overdrawn | left the account overdrawn by $420.75; took the balance to negative $455.75 |
| Split with "with" | with four deposits made at Millbrook, three at Oak Street and two at Riverside; two to A for $2,150 each and two to B for $3,400 each |
| Made up of | amounted to $28,300, made up of $9,200, $9,500 and $9,600 |
| The remaining one | Eight of the nine ranged from A to B, while the remaining one was for $4,700 |
| Fee on each | Each of the four outgoing wires carried a $45 fee posted the same day; charged $45 on each of five wires and $15 on each of four |
| Only through | Apart from the wires and their fees, money left only through two checks, an ACH debit to X and a service charge |
| Total and parts | $4,600 left the account through a $1,900 transfer to X and a $2,700 debit to Y |
| Compared | Debits in March came to X, compared with Y in February; total credits were X, against total debits of Y |
| More than any other | sent three payments totaling $2,785, more than any other sender |
| Same day, as measure | two deposits on the same day at two branches; two of them were made on the same date |
| On each of three dates | sent $450 on each of three dates: August 1, August 12 and September 2 |
| Notes | each noted "supplies"; both with the note "deposit"; with the remittance text "INVOICE 7731"; referencing "PO 5604" |
| Verbs | brought a combined $79,250 into the account; removed $202,000 from the account; originated three of the four wires; were sent or received |
| Apposition | , the largest cash deposit in the export |
| Returned | A check deposited on June 20 was returned one week later, on June 27 |
| Joining words | although, though, whereas |

Trades in shares (`case9`) are left to a person on purpose.

## The third blind exam

When the practice sets hold and the two mistakes above are fixed, have new helpers write fresh cases. Use `helper_prompts/write_blind_exam_c.md` and `write_blind_exam_d.md`, putting in a new folder outside the project. The helpers must not see the project. Score once with `scripts/score_report_check.py`, write the result into `tests/fixtures/README.md` with the commit it was scored at, and only then look at the sentences.
