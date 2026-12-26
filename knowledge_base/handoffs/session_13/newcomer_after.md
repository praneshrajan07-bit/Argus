# The newcomer test again, word for word (25 December 2026)

The same prompt (`helper_prompts/newcomer_tries_the_product_cold.md`), the same two files, a clean copy of the product at commit `6ae0fe2`, a new helper. Both newcomers were AI helpers, not people, and patient ones: a person would be slower and would give up sooner.

| | Before (`newcomer_before.md`) | After |
|---|---|---|
| First screen: what is it, how sure | Checks AI-drafted reports by fixed rules, about 60% sure | Checks a report line by line against the bank's transactions, for the officer who signs it, about 95% sure |
| The report | Refused: `Unsupported positional target extension '.txt'` | Taken as it is |
| The statement | Refused: `Could not match headers` | Taken as it is |
| What it took | A home-made converter, a guessed mapping, 14 scripted claims | One command |
| Minutes to the first useful result | 3, by writing scripts. "Someone who can't script would have got none" | About 1, install included |
| The three planted mistakes | One without scripts, all with them | All three, each with its rows |
| False passes | `VERIFIED` twice, once without reading the report | None. The corrected copy left six statements to a person and said so |
| Use it again tomorrow | No | Yes, "as a first pass on dates, amounts and counts" |

What the second newcomer still missed, and what became of it:

| Missed | Now |
|---|---|
| Nothing said that account number #1234567 was not checked, not even with a wrong number given | Every open statement that names a number says whether it was compared |
| A wrong statement did not say what else in it was open | It does |
| `argus --help` began with "7-Morphism Proof-Carrying ..." | It begins with the job and its command |
| The README showed one of three findings without saying so | It says what the other two are |
| Without the statement, "six listed, then seven" went unnoticed | Not changed. The rule was written and works, but `test_without_records_only_contradictions_inside_the_report_are_shown` expects this very report to show none. Pranesh decides |
| They wanted to see it on a report that is not its own sample | The next newcomer brings their own |

Another helper used the page cold a little earlier. They found all three mistakes and signed. The first result came after 27 minutes, of which about 26 were one stall around their tool's upload of the file; the page's own test uploads the same file in seconds. The likely cause turned up a day later: the app asks the person at the computer to allow every file from outside the project folder, and waits until somebody answers. What they stumbled over is in the message of commit `5ce9cc9`.
