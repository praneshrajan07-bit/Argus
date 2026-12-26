# Notes for whoever changes the checker

A false green is the worst fault this product can have. These notes are what it took to find the ones that were there.

## How a sentence is judged

`report_text` finds the facts, `report_records` arranges the bank's records, `report_grammar` reads the sentence, and `report_check` compares the two. `report_consistency` finds what a report gets wrong about itself, without records. Bank files are read by `adapters/statement.py`.

- A sentence is read by a grammar that must account for **every word**. A word it does not know sends the sentence to a person. An earlier version matched facts loosely: it confirmed 5 of 40 true sentences and gave a false green.
- What was said before may only make a mark more careful, never greener, unless the sentence plainly points back ("these", "they", "the three").
- What a word list accepts without turning it into a condition becomes a false green.
- A file can hold other people's transactions. Every sentence is judged on the customer's own and on all of them.
- What stands after a comma describes a set and does not choose it ("the last purchase, posted on August 10").

## After every change

```bash
python scripts/score_report_check.py               # every labelled sentence and trap
python scripts/change_one_fact.py                  # what stays green when one fact is changed: read all of it
python -m pytest -q tests/test_report_oracle.py    # random accounts, with the truth worked out separately
python scripts/build_page_example.py               # the example on the page has to say what the engine says
```

- **Read what stays green after one changed fact.** Most of it is still true for another reason. "Five deposits at Millbrook" was not: a check had been counted among the cash the sentence spoke of, and no exam had shown it.
- A new form of sentence needs its false twin, in `tests/test_report_oracle.py` or as a trap in `tests/fixtures/report_traps`.
- Look at the reasons too. "Your records show 8 cash deposits" is true and useless when the mistake is that none was over $10,000.
- Give every new rule a planted fault in `scripts/mutation_gate.py`, with one test that notices it at once. Otherwise the whole suite runs for it and times out.

## Things that cost time

- **A question can be a trap.** "Are these amounts coming in or going out?" was asked about a file that held both, and every answer led to wrong marks. Before asking, look whether another column says it, and say what to do when no answer is right.
- What failed most was often not wording but columns: a `Channel` column that hid the wires, a `DC_IND` column of C and D, a customer's name repeated on every row.
- Practice sentences by the author of the checker say nothing about new ones: 62 to 77 percent in practice, 40 percent in the next blind round.
- Pyodide has to be 0.29.3. Version 314.0.2 aborts on `cryptography`.
- Browsers keep files marked immutable. A damaged one comes back on every retry unless the retry asks past the store (`cache: "reload"`).
- A worker takes its security policy from its own response, and `import()` in it goes past a replaced `fetch`.
- Tests that seal a draft with filler prose fail, correctly. Use `with_proven_text` from `tests/proven_text.py` when the test is about something else.
- A folder name with an `&` breaks `npx` on Windows. Call the tools directly: `node node_modules/typescript/bin/tsc --noEmit`.
