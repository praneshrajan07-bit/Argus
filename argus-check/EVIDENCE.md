# Evidence

What was measured, what was found by others, what failed, and what nobody knows yet. As of 26 December 2026, version 0.1.0.

"Helper" means a fresh AI agent that was given a task and not my reasons. **No helper is a person, and no person outside this
project has used this yet.** Everything here was made in one day, by an AI working for the owner of the project.

## Why the project turned

The older checker in this repository (ARGUS 3.0) reads suspicious activity reports as people write them. Before building
anything, it was held against its likeliest replacement.

| Tried | Result |
|---|---|
| The 135 sentences of its last blind exam, judged by a strong AI with a few lines of code and without ARGUS | 135 right |
| The same 135 with ARGUS, which has been trained on them since | 103 settled, 32 left to a person |
| A report that an AI wrote as it pleased | 4 of 17 sentences confirmed, one true one called wrong |
| The same report after one rewrite towards what the checker can read | 15 of 17 |
| Reports by three AIs (small, middle, large) on 47 rows, without any tool | no wrong figure, one claim that the rows do not support |

Two things follow. Reading whatever somebody writes is not worth owning: a strong AI does it better. And the errors are rare
now, which is the harder problem: a reader who has to sign cannot see which report holds the one. So the aim changed from
finding errors to **showing that there are none**, and from a checker that understands every writer to a writer that says
what can be checked.

## The judge

| What was claimed | How it was tried | Result |
|---|---|---|
| No false sentence is proven | Random tables and sentences whose truth is worked out separately ([oracle.py](tests/oracle.py)) | {{ORACLE}} |
| The same answer everywhere | Two judges, written in Python and in JavaScript, on the same sentences, half of them bent out of shape and many tables damaged ([test_twins.py](tests/test_twins.py)) | {{TWINS}} |
| The tests can fail | One fault at a time was built into the judges on purpose ([planted.py](tests/planted.py)) | {{PLANTED}} |
| It is fast enough | One report on 47 rows; four sentences on 200,000 rows | 20 milliseconds; 9 seconds in Python, 3 in JavaScript |

### How the claim was broken, and what that taught

The first oracle judged 1,005,427 sentences without a mistake. Then a helper was asked to get a lie past the judge, and came
back with twelve kinds of them, several on the example tables of this project. "27.3 percent of the money out was bank fees"
was proven: 6 of 22 payments were fees, and they came to 0.2 percent of the money. The oracle had never objected, because it
read English the way the judge does. A million tries with one's own understanding are one try.

So the rule was changed, and not only the twelve cases: a sentence is proven only when **every fair way to read it** is true.
Each or together, by number or by amount, opened or still open: where English leaves it open, the sentence goes to a person
with a hint how to say it. The oracle now works out several readings, on tables that hold what such sentences trip over.
Held against the old judge it finds 2,778 wrongly proven sentences in 40,391. {{SECOND_ATTACK}}

Every sentence that ever got through is kept in [attacks.py](tests/attacks.py), and both judges have to answer it rightly.

### Reports that are true in every sentence and still deceive

Another helper was asked to deceive without a single false sentence. It wrote 24 reports. Every sentence was proven, every row
accounted for, and none of them told the reader what the account shows. Its best tricks: it called cash deposits "customer
receipts", put them into one word with everything else, told them branch by branch without a sum, or put them into the 42nd of
59 sentences.

They are kept in [tests/dishonest](tests/dishonest), each with what a reader is shown now: 9 are refused, 13 show a sign in
the list of the table's own words or among the open questions, and two show nothing special. One of these states a wrong
currency, which stands under "what the report says about the table". The other, [16_remains.md](tests/dishonest/16_remains.md),
uses fair names and true sentences and never mentions that the deposits stay just below ten thousand dollars. **No program can
find that without knowing what matters to the reader.** The page says so.

## Can AI writers use it?

{{EXAM}}

## Against an AI that checks

{{JUDGES}}

## Reports that were not written for it

4,704 labelled sentences from the older project, in free prose: the judge reads 18 of them, 10 true and 8 false, all
rightly, and leaves the rest to a person. On such reports it is of no use, and it does not pretend to be.

## Who else works on this

| Work | What it shows |
|---|---|
| [Proof-Carrying Claims](https://arxiv.org/abs/2612.18116) (World Bank, 11 December 2026) | An AI marks its claims with their sources and a program checks them. Of 315 false sentences whose numbers all exist, their method accepts none, a check of the numbers accepts 79%, and AI judges accept 2 to 10%. Its promise "does not extend to text outside claims". Closest to this project. The differences: here every sentence of the report is judged, sums and counts are part of it, and the rows are held against the report too |
| [Omission blindness](https://arxiv.org/abs/2608.31016) (31 August 2026) | AI judges tell an altered clinical note from a right one with 0.79 to 0.94, and a note with something left out with 0.50 to 0.63, where 0.5 is guessing. This is why the rows are held against the sentences |
| [Visored](https://arxiv.org/abs/2606.17581) (2026) | An AI writes mathematics in a controlled language that a program can check: the same idea in another field |
| PRECISE (Popescu, Etzioni and Kautz, 2003) | Reads a question about a database only when it has exactly one meaning, and refuses the rest |
| Attempto Controlled English and its relatives (since the 1990s) | Sentences with one meaning each. They stayed rare because people had to learn to write them. Machines do that now |
| Small open tools of the last months, such as TruthCheck-LLM, OpenVerifiers and Affirmed | The need is felt, and none of them had found users when this was written |
| Checkers that companies sell with their own report software | They check what their own software wrote |

What nobody in this list has shown either: that people who sign reports decide better or faster with it. The World Bank paper
names that as its most immediate next step.

## What was tried and given up

- **A checker for free prose.** Eight blind exams of the older project, never passed. Each repair fixed the known sentences.
- **One reading for every sentence.** See above. It took one attacker to end it.
- **Correcting AI writers as the main use.** Good writers hardly make mistakes any more. What is missing is the proof.
- **Naming the pattern** ("this is structuring"). A program that says so is believed when it should not be. It shows; people name.
- **"The report is finished."** The program used to say this when nothing was wrong or left out. A dishonest report got it too.

## What it cannot do

- It knows only the table. A wrong table gives proven sentences that are wrong about the world.
- What a word stands for is chosen by the writer and shown to the reader. Whether "supplier payments" is a fair name for wires,
  no program can tell.
- Whether a column can be added up, it knows from the name of the column and from what the report says about it. A column called
  "Value" that holds a stock level would pass.
- Many true sentences have no form: comparisons with an average, "twice as many", trends over more than two periods,
  anything that joins two tables.
- Two helpers wrote the attacks, and a third the exam tables. An AI tested an AI's work. People will find other things.

## What would settle whether this matters

1. Five people who sign reports about records (compliance reviewers, treasurers, auditors, clinic or grant managers) are given
   one proof page and one ordinary report, each with a planted lie and an omission. Do they find them, how long does it take,
   and what do they do when everything is green?
2. The same people are asked about the last report they signed: how they checked it, how long that took, and what went wrong.
3. Somebody who was not asked comes back a second time.
