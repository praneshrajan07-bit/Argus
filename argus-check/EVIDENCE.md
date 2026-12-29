# Evidence

What was measured, what was found by others, what failed, and what nobody knows yet. As of 29 December 2026, version 0.1.0.

"Helper" means a fresh AI agent that was given a task and not my reasons. **No helper is a person, and no person outside this
project has used this yet.** Everything here was made on two days, 26 and 29 December, by an AI working for the owner of the project.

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

## Who has the problem

Read at the source on 26 December 2026. None of these people has seen this program.

| Source | What it shows | How far it carries |
|---|---|---|
| [Databox](https://databox.com/research-reports/using-ai-you-dont-trust), June 2026, a little over 100 business users | 74% have sent out a report or a decision with a number from an AI that turned out wrong. 23% had worked a number out again from its source in the last 30 days. Of three planted mistakes, 5% found all and 25% none | A survey by a company that sells analytics. How people were found is not said |
| [ProAML Training](https://learn.proamltraining.com/insights/post/how-to-write-sar-or-str-narrative-that-passes-qa-review), October 2026 | What makes a reviewer send back a report on suspicious activity: among other things, that the money cannot be followed from the words alone, and that people who paid in are not named | One trainer's experience, without figures |
| [Botminds](https://www.botminds.ai/solutions/sar-narrative-and-filing/ffiec-sar-quality-guidance), October 2026 | Amounts and dates that do not agree with the records fail such a report. Two versions of one deposit in two extracts are its example | A company that sells a checker of its own. It gives no rate |
| [Hummingbird](https://www.hummingbird.co/resources/our-explorations-with-ai-narrative-generation), undated | Its technical head on reports written by an AI: even when nearly all is right, "that 1% of doubt will force investigators to check every detail" | One sentence by somebody who sells to these investigators |
| [FIS with Anthropic](https://www.pymnts.com/artificial-intelligence-2/2026/fis-and-anthropic-collaborate-to-enable-agent-first-banks/), May 2026 | An AI that gathers the evidence for such cases is being built with two banks. The writer will be a machine, and the platform will bring its own check | An announcement |

What none of them says is how long a person spends on this before signing, and whether they would look at a proof. That is what the
[five conversations](TRY_WITH_PEOPLE.md) are for.

## The judge

| What was claimed | How it was tried | Result |
|---|---|---|
| No false sentence is proven | Random tables and sentences whose truth is worked out separately ([oracle.py](tests/oracle.py)) | 3,222,961 sentences, no mistake |
| A closing balance is right, whatever the order of the rows | Every statement of five rows with three amounts, in every order in which a file can list them ([test_review.py](tests/test_review.py)) | 144,504 balances, no mistake. Most are asked about, because their rows do not follow one another |
| The same answer everywhere | Two judges, written in Python and in JavaScript, on the same sentences, half of them bent out of shape and many tables damaged ([test_twins.py](tests/test_twins.py)) | 248,185 sentences, no difference |
| The tests can fail | One fault at a time was built into the judges on purpose ([planted.py](tests/planted.py)) | 163 of 163 were noticed. Of 120 at random places, 60 by a reviewer and 60 after the repairs, 111 were. Seven of the other nine are caught now, and two sat in conditions that did nothing |
| It is fast enough | One report on 47 rows; four sentences on 200,000 rows | 34 milliseconds; 14 seconds in Python, 4 in JavaScript |

These are the last runs, on the final version. On the way there, two programs that check each other did what they are for. In
several million sentences the oracle was wrong twice ("on or after February 3" is not "after February 3"), and the judge twice,
both times about the closing balance of a day whose rows are turned round.

**The second of these came out only after this page had said "no mistake"**, in the first run on another computer. A million clean
sentences had come before it. The repair had closed the example and not the class, the same mistake as after the first attack (see
below). So the rule has a reason now instead of a threshold: when one thing explains every step of a statement, a day ends with what
it began with and all that moved in it, whatever the order of its rows. And it was not left to chance again, but tried on every
statement of five rows that three amounts allow. On the version before, the same test with four rows finds 144 mistakes in 4,788.

### How the claim was broken, and what that taught

The first oracle judged 1,005,427 sentences without a mistake. Then a helper was asked to get a lie past the judge, and came
back with twelve kinds of them, several on the example tables of this project. "27.3 percent of the money out was bank fees"
was proven: 6 of 22 payments were fees, and they came to 0.2 percent of the money. The oracle had never objected, because it
read English the way the judge does. A million tries with one's own understanding are one try.

So the rule was changed, and not only the twelve cases: a sentence is proven only when **every fair way to read it** is true.
Each or together, by number or by amount, opened or still open: where English leaves it open, the sentence goes to a person
with a hint how to say it. The oracle now works out several readings, on tables that hold what such sentences trip over.
Held against the old judge it finds 2,778 wrongly proven sentences in 40,391.

**A second attack** went at the repaired judge. It came back with 61 cases: 83 false sentences proven, and 35 true ones called
wrong. The arithmetic had held, and so had the reading of English. What broke was something else: **what a row, a cell or a
date stands for.** A line "Total" was counted as one more record. A row with 5 laptops was one laptop. "Returned orders in
March" were ordered in March and came back in May. Its best sentence was about the way the first repair had been made: a list
of dangerous words closes the example and not the class.

So the rule was turned round. A word was allowed unless it looked dangerous; now a sentence is proven only when it is plain
what the table means, or when the report says it. Two date columns, a status of today, a sum among the records, cents under
the name of dollars, several answers in one cell: the program asks. It also says what its proofs take for granted, such as "one
row is one order", because no cell says that. All 61 cases are tests now ([second_attack.py](tests/second_attack.py)). The price:
of the 44 true sentences in them, 16 are proven, and the others need a word of explanation first. So a second collection
pulls the other way: six reports by AI writers ([exam](tests/exam)) have to stay proven.

**A third attack** was told to leave the arithmetic alone and to look at ordinary tables, as offices, clinics, shops and clubs
have them. Before a usage limit cut it off, it had 216 sentences proven in 93 tables, most of them wrong about the world, and 14
true ones called wrong:

| The table | The sentence that was proven | What is true |
|---|---|---|
| visits, with a column Name | There were 12 patients. | 12 visits by six patients |
| invoices, with a column Status | Six invoices were paid in March. | two are overdue, one is open |
| orders with a return reason | In March, there were three returns. | ordered in March, and returned later |
| tickets and their price | The ticket sales totaled $41. | 198 tickets, $2,119.50 |

Not one of these is a mistake in the sums or in the English. **What a row, a day or an amount stands for is written in no table,
so no program can know it**, and a longer list of dangerous words would have closed 40 more examples and not the class. The
belief that had to go was that a mark can stand alone.

Proof assistants have the same problem and solve it by printing the axioms of a proof. So does this program now. Everything it
can do has its line: to count rows is to take one row for one thing, to choose them by a day is to take that day for theirs, to
add them up is to hold that they are amounts of one kind. A report rests on five to eleven such points. Those that the table itself speaks against stand
before the report ("Status says Paid (6), Cancelled (1)"), the others after it, and the first line says "proven, if 10 points are
so" until somebody who knows the table has ticked them.

Of the attacker's 105 tables, each sentence now gets no mark, or its reader is shown the very thing that makes it false
([third_attack.py](tests/third_attack.py)). Where a rule could settle it, there is one: "Not paid" is not paid, a payment that is
due is a plan, and a line that adds up the others is no country.

**A fourth attack** went for the list itself: it looked for sentences that are proven and false although somebody who knows the
table would confirm every point. About 340 sentences gave 64 cases, and nearly each was a gap of its own kind. "Six patients had
no allergies" took an empty cell for none. "Unknown" counted as no. A delivery date was only the agreed one. "A. Ruiz" and "Ana
Ruiz" are one teacher, and there are two Springfields. A fridge was too warm between two readings. 99 stood for "no answer". A
site without an accident has no row, so "the fewest accidents" forgot it. Version 1.10 was taken for 1.1, and the average of a
wind from 350 and one from 10 degrees blew from the south.

Each has its line now, or its sentence gets no mark ([fourth_attack.py](tests/fourth_attack.py)).

**A fifth look** was short on purpose, to see how often this happens and not only that it does. A helper invented 40 ordinary
tables, wrote down for each what somebody who works there would know, then 101 sentences that a report might hold, and only
then ran the program, once. It marked 59 of them, and refused the others or left them to a person. 31 marks were false in the
world behind the table: a cancelled job, a loan that was a renewal, a deposit inside an amount, the evening milk that nobody had
entered. **Each of the 31 rests on a point that is not so in that world**, 24 of them on one of their own and 7 on the first, that
the table is right and complete. So few cannot show that it never happens; one in ten would still be possible. The tables,
their worlds and the sentences are in [ordinary.json](tests/evidence/ordinary.json).

Then it was allowed to aim. 33 more tries gave 17 gaps with four causes, most of them in what the writer decides: the rows that a
word leaves out (a cut finger was not called an accident), a limit ("passed" from 50 points on, when the school says 60), a name
that nothing in the table backs ("new" patients), what became of a parcel, and dates whose order only the writer knew. Each is
asked about now ([fifth_attack.py](tests/fifth_attack.py)).

The list has grown from 9 kinds of points to 24, one for each thing that the judge can do or the writer can decide. **Is it
complete? Nobody should promise it.** What can be said is that a gap in the list is a fault that can be found, named and closed
once for all tables, and that a wrong guess about a table never was.

Every sentence that ever got through is kept in [attacks.py](tests/attacks.py), and both judges have to answer it rightly.

### What a report leaves out

"All rows are accounted for" was the first answer to this, and it was not enough. When every sentence about the returned
orders was taken out of a shop's report, the line still said so, because other sentences had counted the same rows by item. By
the measure this project had set itself, that leap had failed.

Now the first line names a group that is passed over while its neighbours are told. The test takes every group that eight
reports tell out of them, one at a time, with all its sentences ([test_corpora.py](tests/test_corpora.py)): 114 gaps. 83 are
named in the first line, 30 more by name in the list below it, and for one small one the reader sees that its column is hardly
told. None goes without a sign.

**That was still not enough**, and a fresh reviewer showed it in one move: they took the two sentences about who received the
wires out of the bank report. "18 proven" became "16 proven", and nothing else changed. The program thought in kinds: wires had
been told. That $55,700 had gone to one company was in no sentence and on no line, and my own test could not see it, because it
took its groups from the judge that it was testing. In a list of 22 payees one had 40 percent of the money and was named nowhere.

Now, in every column that the report speaks of, everybody and everything with a tenth of the money, or with a quarter of the rows
where there is none, is listed when no sentence is about it alone. The smaller ones are counted, with what they come to together,
so that the reader knows what the silence is worth. A quarter of the money puts a name on the first line, whatever the report
speaks of: "Harcourt Consulting (76% of Amount) is not named". And a new test
([test_review.py](tests/test_review.py)) finds the names in the reports without asking the judge: 61 names were taken out, and each
one shows.

### Reports that are true in every sentence and still deceive

Another helper was asked to deceive without a single false sentence. It wrote 24 reports. Every sentence was proven, every row
accounted for, and none of them told the reader what the account shows. Its best tricks: it called cash deposits "customer
receipts", put them into one word with everything else, told them branch by branch without a sum, or put them into the 42nd of
59 sentences.

They are kept in [tests/dishonest](tests/dishonest), each with what a reader is shown now: 9 are refused, and the other 15 show at
least one sign in the list of the table's own words or among the open questions. That is less than it sounds. The cleverest,
[16_remains.md](tests/dishonest/16_remains.md), uses fair names and true sentences and never mentions that the deposits stay just
below ten thousand dollars. Its reader learns that it does not say who got the money, and not that. **No program can find what is
missing without knowing what matters to the reader.** The page says so.

### What a fresh reviewer found

The last helper got the program and the texts about it, without my reasons, and was asked for the one thing likeliest to sink it
and for every sentence that says more than the program shows. Besides the missing names above:

| Found | What became of it |
|---|---|
| A statement that lists the newest day first, but each day from its beginning, got a wrong closing balance proven and the right one called wrong | The program asks. Every step of the balance has to fit in size and direction. The random tests never turned the rows of a day round. They do now. They find the fault in the old version, and they found two more in the repaired ones, one after the other (see above) |
| "There is nothing left to repair" stood under 11 of the 24 deceptive reports, although this file said that such a sentence had been given up | It says: "That does not make the report complete." |
| A figure that the program could not read stood under "No row shows these. Tick what you stand by." | It is marked as checked by nobody, on the first line too, and cannot be ticked |
| "Your files never leave your computer", which is not so when an AI writes the report | The front page says who sees the table |
| The front page opened with output that the program had never printed | It is real output now, and a test holds it to that |
| Two results could not be worked out again by anybody | Their [material](tests/evidence) is here: the tasks as they were set, the 18 reports, the 218 sentences, and all answers |
| An Excel file was read as garbage | It is refused, with what to do instead |

## Can AI writers use it?

Six fresh AIs, two small, two middle and two large, each got a table they had never seen, this program and its own guide, and
a reader to write for. (The program was an earlier version of the same day.)

| Table | Writer | First draft: proven, wrong, open | In the end | Checks needed |
|---|---|---|---|---|
| A club's bank account, 80 rows | small | 21, 0, 11 | 36 proven, 0 wrong | 4 |
| Visits to a clinic, 153 rows | middle | refused: a word was not clear | 24 proven, 0 wrong | 9 |
| Support tickets, 174 rows | large | 8, 0, 36 | 22 proven, 0 wrong | 14 |
| Electricity meters, 224 rows | small | 1, 0, 21 | 29 proven, 0 wrong | 6 |
| Payments by a town, 69 rows | middle | 34, 2, 10 | 36 proven, 0 wrong | 6 |
| Orders of a shop, 214 rows | large | 10, 0, 47 | 35 proven, 0 wrong | 17 |

Together 182 sentences are proven, and every row is accounted for. Of the sentences left to a person, about eight state a fact
("The balance is running down"), so about 96 of 100 facts are proven; the mark to reach was 90. The program caught one real
error on the way, a median of 18.5 that is 19. What the writers missed most: working with two columns (what is left after
costs), comparing two sums, and "the lowest month". After the second attack, two of the six reports needed clearer names, and
one the word "placed".

**Are the proven sentences true?** Two other helpers, one of the large and one of the middle size, worked all 182 out with code
of their own. They did not know that 36 altered sentences had been mixed in. They found all 36, called none of the 182 false,
and two of them unfair by their names: "time per urgent ticket" was the time to solve it, and "total postage" left out the
postage of returns, which has a column of its own.

**And with the points to confirm?** Two more small AIs got tables with traps in them: visits by a few people who come again, and
invoices of which some are cancelled or overdue. Both reports ended without a wrong sentence, after 8 and 9 checks. Neither
called visits patients or open invoices paid, and one asked its reader whether "settled" means paid. One reads like a list:
"16 visits had Reason Flu. 8 visits had Reason Blood pressure." The program can prove a report. It cannot make it a good one.

**Is there a story in them?** Each table held something that a reader should know, and the writers were not told so. All
six reports lead to it: cash taken out in a club, long waits in one department, one product whose support collapsed, one
building whose use rose, 14 payments just below £10,000, and a glass carafe that loses money. The one on electricity did not
see that the rise falls on weekends.

## Against an AI that checks

The likeliest replacement is a strong AI that is asked to check the report. So three fresh ones of the largest model available
here got 18 reports to sign or not: the six of the exam, each once as it was, once with one figure changed, and once without any
sentence about one group of rows. They could write and run code, and were asked for both kinds of fault. Written down before:
"it finds 6 of 6 changed figures and 3 or 4 of 6 omissions, and calls a few right sentences wrong."

| 18 reports | The AI with its own code | argus-check |
|---|---|---|
| 6 changed figures | 6 found | 6 found (it had written them itself, so this proves nothing) |
| 6 omissions | 6 found | 5 found then. All 6 show now, one of them only in the list below the first line, since the AI had pointed at it |
| 6 complete reports | 6 signed | 6 without a false alarm |
| For each report | 33,000 tokens, 69 seconds | no tokens, under a second |
| Beyond the question | saw that a rise falls on weekends, that a fall in the averages came from the mix of tickets, and that a cost was held against the wrong sales | nothing. It cannot |

**The expectation was wrong, and in the rival's favour.** Whoever only wants to know whether a report is right can ask a strong AI
and will be served as well, or better. What the AI gives is its word, though: who doubts it has to ask another one, or do the
work again. What this program gives is the rows behind every sentence, the same answer every time, on a computer without a
network, for whoever wants to look, also years later. That is the whole difference, and whether it is worth something to
the people who sign is not known.

`python tests/test_evidence.py` works out this comparison, the truth of the 182 sentences and the 101 ordinary ones again from the
material.

Two limits of this comparison: some omissions had left traces in the text ("both teams", an empty line in a list), and the
AI had been asked for omissions by name. Others have measured that AI judges miss them when they are not (see below).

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
- **"The report is finished."** The program used to say this when nothing was wrong or left out. A dishonest report got it too. It
  came back once in other words ("nothing left to repair"), and a reviewer had to find it.

## What it cannot do

- It knows only the table. A wrong table gives proven sentences that are wrong about the world.
- What a word stands for is chosen by the writer and shown to the reader. Whether "supplier payments" is a fair name for wires,
  no program can tell.
- What its rows, days and amounts stand for, it asks. If the person who signs ticks a point that is false, the marks are worth
  nothing. Whether people read the points or just tick them is the most important thing that nobody has tried.
- The judge has 3,270 lines, more than twice as many as on its first day. It can still be read from top to bottom, but not over a coffee.
- Many true sentences have no form: comparisons with an average, "twice as many", trends over more than two periods,
  anything that joins two tables.
- Somebody can still be missed by name. A name inside free text ("Workshop on Saturday - Ray Dunn") is no name for the program, and
  one supplier in three spellings is three suppliers, each with a smaller share.
- The tables, the attacks and the reports were invented by helpers, and those are AIs of the same kind as the one that made the
  program. People will find other things.

## What would settle whether this matters

1. Five people who sign reports about records (compliance reviewers, treasurers, auditors, clinic or grant managers) are given
   one proof page and one ordinary report, each with a planted lie and an omission. Do they find them, how long does it take,
   and what do they do when everything is green?
2. The same people are asked about the last report they signed: how they checked it, how long that took, and what went wrong.
3. Somebody who was not asked comes back a second time.
