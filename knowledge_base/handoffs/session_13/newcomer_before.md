**The product only partly did the job.** It refused both files as given. After I converted the statement and rebuilt the report as JSON, it pointed out every wrong number. It never said which statements can't be confirmed, and it also passed a version whose wording was still wrong.

This wasn't a fully blank test: my session had auto-loaded the project's CLAUDE.md and a memory index about it. I used only the command line and docs, and read no source or tests. `Argus\` gained only `argus_verify.egg-info`.

**1. First screen**

It checks AI-drafted suspicious-activity reports against bank data using fixed rules, so bank compliance teams can defend them to regulators. I'm about 60% sure. "7-Morphism", stablecoins, Azure and post-quantum signing hid the main point, and nothing says "give it a report and a statement".

**2. Guesses and sticking points, in order**

1. The README never mentions checking a written report. I guessed `--ledger` meant the statement.
2. The version is v2.9 in the README, v2.8 in `--help` and 1.1.0 in pip.
3. The statement was refused: `Could not match headers ['Balance', 'Date', 'Deposits', 'Description', 'Withdrawals'] to any built-in TMS preset`.
4. The report was refused: `Unsupported positional target extension '.txt'; specify an explicit verification flag`.
5. I found no docs for the custom mapping's field names. I guessed, and the errors gave me two: `tx_id_col Field required`, `event_at_col Field required`.
6. The mapping still failed: `Row 1 column 'Deposits': empty monetary amount`. Separate debit and credit columns and US dates aren't supported.
7. I wrote a converter, inventing transaction IDs, noon timestamps, and account and party names.
8. The starter `claim_ir.json` has no place for the report's text. I found `--proposal` in a 68,000-character schema, with no sample file, and guessed which sentence went in which of six required sections.
9. The text output names no amount or sentence. I needed `--format json`.
10. I first cited all 12 statement transactions, which hid the missing 06/13 check. Citing only what the report lists revealed it.
11. The `--claim-ir` route failed with `Narrative references nonexistent transaction ID 'CASH-COUNTER'`. That was an account name I had invented, in a narrative I never wrote.

**3. Did it say whether the report is right?**

Report's own words only:
`FAILED (2 violation(s): ['NO_FACTUAL_CLAIMS', 'NARRATIVE_UNVERIFIED_AMOUNT'])`

With 14 claims I scripted from the report:
`FAILED (8 violation(s): ['UNKNOWN_TRANSACTION_ID', 'ARITHMETIC_TOTAL_MISMATCH', 'UNKNOWN_TRANSACTION_ID', 'ARITHMETIC_COUNT_MISMATCH', 'UNKNOWN_ENTITY_ID', 'MATERIAL_OMISSION_CHERRY_PICK', 'NARRATIVE_UNVERIFIED_AMOUNT', 'NARRATIVE_UNVERIFIED_AMOUNT'])`

| Report statement | Own words only | With my scripted claims |
|---|---|---|
| 06/09 cash deposit of $9,300 | Caught: `unverified amount '$9,300'` | `claimed 9300, exact ledger sum is 9800` |
| Seven cash deposits | Silent | `claimed 7, actual 6` |
| Check on 06/18 | Silent | `unknown transaction 'CHECK-2003-06-18'` |
| 06/13 check left out of the report | Silent | `omitted 1 eligible USD transaction(s)… ['CHECK-2003-06-13']` |
| John Doe is owner and signer | Silent | `unknown entity 'ENT-JOHN-DOE'` (an ID I made up) |
| Checks payable to Doe's and deposited at XYZ Bank; car lot with under 10 vehicles; cash source unknown | Silent | Silent |

It can't really confirm the account number or holder either, because I typed those into the converted file.

**False passes:**
- **Wrong wording passed:** I fixed the $9,300 and supplied only true claims, but left "seven cash deposits" and "06/18 $9,800" in the text. It printed `VERIFIED (disposition=SAR_ESCALATION_DRAFT, claims=12)`. The text check reacts to "7 transactions" and "2003-06-18", but not to "7 cash deposits" or "06/18/2003".
- **Report never read:** the documented `--claim-ir` route printed `VERIFIED (disposition=SAR_ESCALATION_DRAFT, claims=3)` without ever seeing the report.

**4. Minutes to first useful result**

About 3 minutes to the $9,300 finding and 5.5 to the full list. That is an AI agent writing scripts quickly. Someone who can't script would have got "none".

**5. Would I use it again tomorrow?**

No, not for a written report. Matching each sentence to a transaction ID is most of the checking, and `VERIFIED` doesn't mean the text is right. The good parts were an easy install, fast runs, specific errors and exact arithmetic messages.

**6. What would have helped most**

1. One command that takes `report.txt` and an ordinary bank `statement.csv` as they are.
2. A result per sentence: right, wrong (the statement says X), or can't be confirmed from this statement. It should never print `VERIFIED` without listing what it didn't check.
3. A plain first README screen with one wrong report and the output it produces, plus a sample `--proposal` file and documented mapping fields.

**To reproduce**

Run `argus verify --ledger &lt;statement&gt; --intake-map auto --proposal &lt;proposal&gt; --format json` with these files:
- Statement: `C:\Users\Pranesh\AppData\Local\Temp\claude\s\300053823225\scratchpad\newcomer\work\statement_keyed.csv`
- Full list of findings: `C:\Users\Pranesh\AppData\Local\Temp\claude\s\300053823225\scratchpad\newcomer\work\j_cites_only_what_report_lists.json`
- Wrong wording passed: `C:\Users\Pranesh\AppData\Local\Temp\claude\s\300053823225\scratchpad\newcomer\work\e_prose_still_wrong.json`
