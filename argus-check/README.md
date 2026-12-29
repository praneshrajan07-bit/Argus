# argus-check

**Put your name only under what is proven.**

An AI writes a report about your data in a minute. Whoever signs it still has to know that it is true. `argus-check` is a
small program without any AI. It holds every sentence of a report against the rows of a table, and every row of the table
against the sentences. And it says what no program can know, so that you can. This is what it prints about a report of four
sentences on [eight invoices](examples/invoices.csv), shortened where it says `...`:

```
$ argus-check check examples/invoices.md examples/invoices.csv

2 proven, 1 wrong, 1 for a person, 1 title. 2 of 8 rows are accounted for; Harcourt Consulting (76% of Amount) is not named. ...

WRONG
  The average invoice was $1,134.30.
      Average invoice: $1,034.30, not $1,134.30.

FOR A PERSON TO JUDGE. ...
  This is a normal month.

TO CONFIRM. ...
  2. Each invoice counts, whatever became of it.
     The table: Status says Paid (6), Cancelled (1) and Overdue (1).
```

The trick is not to understand whatever somebody wrote. It is to have the writer, which is a machine now, say facts in
sentences that have exactly one meaning. There are 40 forms of them, and they read like English.

## Try it in two minutes

Open [`site/index.html`](site/index.html) in a browser. It is one file and needs nothing else (GitHub shows its source:
download it first). Change a number and watch the mark change. Then try to get a false sentence past it: if you find one, that
is the most useful thing you can send.

## Use it

**With the AI you already have, and nothing to install.** The same page has a part "Use it on your own table". Open your CSV
there, copy the instructions, give them to your AI, and paste its report back.

**With an AI that can use tools** (Claude Code, or anything that speaks the Model Context Protocol):

```
git clone https://github.com/praneshrajan07-bit/Argus
pip install ./Argus/argus-check
claude mcp add argus-check -- argus-check mcp
```

Then ask for a report about a CSV file. The AI reads the guide, writes, checks and repairs, and hands you a **proof page**:
one HTML file with the report, the table and the judge in it. Anybody can open it and check again, without a network.

**By hand:**

```
argus-check look  account.csv                       what is in the table, and words to start with
argus-check guide                                   the sentence forms, on one page
argus-check check report.md account.csv             what is proven, wrong, left to a person, and left out
argus-check page  report.md account.csv -o proof.html
```

Python 3.11 or newer, and nothing else.

**Who sees your table?** The program and the page send nothing anywhere. An AI that writes the report does see the table, or a
summary of it. Give it only what that AI may see.

## What a ✓ means, and what it does not

It means: the rows of the table show this sentence, in every fair way to read it, **if the points to confirm are so** and
the words mean what the report says they mean.

"Every cash deposit was under $10,000" gets a ✓. "The cash deposits were under $10,000" does not, because it could mean each
of them or all together. And "There were 12 patients" gets one together with a question: *One row is one patient?* No table says
what its rows, its days and its amounts stand for, so no program can know it. What this one does is to name such points, five to
eleven in a report, with what the table itself says against them. Proof assistants in mathematics do the same when they print
the axioms of a proof. The list has had gaps, and nobody should promise that it has none left.

A ✓ does not mean that the table is right, that the names are fair, or that the report says what matters. An AI that was told
to deceive wrote reports in which every sentence was proven and every row accounted for, and which still hid the one thing
the reader needed to know. So the program also lists what the table holds in the table's own words, with the name the report
gives it, and who has much of the money without being named. The names and sizes in that list are the table's, whatever the
writer does. It cannot tell you that an honest report has missed the point: that stays with you.

## How it was tested

- **By attackers.** Five AIs, one after the other, were asked to get a lie past it. Each of the first four found a kind that nobody
  had thought of: sentences that English leaves open, lines that are no records, ordinary tables where twelve rows are not
  twelve patients, and 64 gaps in the list of points itself. Each time the rule was changed and not only the cases. The fifth
  measured first: of 101 ordinary sentences about 40 ordinary tables, 31 got a mark that was false in the world behind the
  table, and each of the 31 came with a point that warns of it. Then it aimed at what looked weak, and found 17 more gaps with
  four causes. They are closed. A sixth would find something too.
- **By a fresh reviewer**, who was given the program and these texts and none of the reasons. They found a wrong closing balance
  marked as proven, and a report that no longer said who got the money and looked just as complete. Both are repaired, and every
  finding is a test.
- **By random sentences.** A second program works out the truth of random sentences about invented tables, in every way to
  read them: 3,222,961 sentences, no false one proven, no true one called wrong. An earlier version had passed a million and still
  held a fault. It is told in the evidence.
- **By a second judge.** The same rules, written again in JavaScript: 248,000 random sentences and damaged tables, no
  difference.
- **By faults planted in it on purpose.** One at a time: 163 of 163 were noticed by the tests. Of 120 at
  random places, half of them by the reviewer, 111 were, and seven of the other nine are now.
- **By six AI writers** who got a table they had never seen. All reached a report without a wrong sentence and with every row
  accounted for. Two other AIs worked out all 182 proven sentences with code of their own: none is false, two have an unfair name.
- **By taking things out.** Every group of rows that eight reports tell was removed from them, one at a time: 114 gaps, and each
  one shows. So do all 61 names that were removed, found without the judge's help.

**And against its likeliest replacement.** A strong AI that may write code found every changed figure and every omission in 18
reports. This program finds them too, and learned one of them from the AI. If you only want to know whether a report is right,
ask one. What it gives you is its word. This gives you the rows behind every sentence, the same answer every time, and a page
that anybody can check again without an AI, a network or you.

All of it, with what went wrong on the way, stands in [EVIDENCE.md](EVIDENCE.md).

## What it cannot do

- It reads only its own sentence forms. A report that was not written for it gets almost nothing proven, and says so.
- It reads one table at a time, as CSV. It does not join tables, and it knows nothing of the world outside the file.
- It knows no trade: not what structuring is, and not whether a bill is too high.
- English only.
- Nobody outside this project has used it yet. No person who signs reports for a living has been asked.

## How it works

[`argus_check/judge.py`](argus_check/judge.py) decides everything. It uses nothing but Python's standard library and exact
fractions, and is written to be read from top to bottom. [`web/judge.js`](argus_check/web/judge.js) is the same judge written
a second time, for the browser. The two are held against each other in the tests. Everything else only helps to write a
report or to show the answer.

| | |
|---|---|
| [NORTH_STAR.md](NORTH_STAR.md) | why this exists, how it chooses, what would end it, and what comes next |
| [EVIDENCE.md](EVIDENCE.md) | what was measured, what attackers found, who else works on this, what failed |
| [examples](examples) | an invented bank account, eight invoices, and the real test runs of this project, each with its report |
| [plugin](plugin) | the same for Claude Code, as a plugin with a skill |
| [tests](tests) | the oracle, the attacks, the dishonest reports, the planted faults, and the [material](tests/evidence) behind two results |

To run the tests: `pip install -e ".[dev]"`, then `pytest`, `python tests/oracle.py 100000`, `python tests/test_twins.py 50000`
and `python tests/planted.py`.

Apache 2.0.
