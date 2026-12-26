# How to repeat a blind round

A blind round shows how the checker does on sentences it has never met. Its first score is the only one that counts.

1. Freeze the version: `git worktree add --detach ../exam HEAD`.
2. Give each prompt below to a writer who has never seen the checker, in a new folder outside the project. The best writers would be people who write these reports. So far they were AI helpers.
3. Score each file **once**, in the frozen copy, before anybody reads the sentences: `python scripts/score_report_check.py case1.csv case1.txt`. When ARGUS asks a question about a file, count the worst answer a person could give.
4. Write the figures into [tests/fixtures/README.md](../tests/fixtures/README.md) and the README, good or bad. `python scripts/verify_promises.py --latest-round` holds the two together.
5. Only then read, fix, and keep the files as tests.

**Never use a real report or real records.**

## Sentences as an experienced analyst writes them

````text
You are writing an exam for a tool that compares sentences from bank reports with bank records. Work ONLY inside this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>/examC . Do NOT open, read or search any project files or any other folder: the point is that you have never seen how the tool works, so do not look, and ignore any project notes you may have been given.

Make 3 cases. For each case N (1, 2, 3) write two files:

1. caseN.csv : an ordinary export of one US bank or credit union account, as a customer or a bank employee would download it. Invent it. 15 to 30 transactions over 3 to 12 weeks, dates between 2018 and 2025. Make the three exports look different from each other (column names, date style, how money in and out is shown, description style, with or without a balance, with or without lines above the column names). All people and firms must be invented.

2. caseN.txt : 45 sentences, one per line, as they would stand in the "what happened" part of a suspicious activity report about that account, written by an experienced analyst at a bank. Natural professional prose, full sentences, varied. Put a label and a bar in front of each sentence:
   T|  the export shows that everything in the sentence is true
   F|  the export shows that something in the sentence is false (one wrong fact: an amount, a date, a count, a total, a direction, a method, a name, a branch, an order of events, a range, an average, a balance ...)
   U|  the export cannot show it either way (motives, identity, where money came from, what it was for, what somebody said, other accounts, earlier reports ...); mix true-looking figures into about half of these
   About 20 T, 15 F and 10 U per case, in mixed order.

Check every T and F label by computing it from the CSV with a small script (keep it in a subfolder called check). If a sentence could fairly be read two ways, rewrite it so it cannot.

When done, answer with a short table: case, number of transactions, number of T, F, U, and any label you were unsure about.
````

## Sentences as an AI drafting tool writes them

````text
You are writing an exam for a tool that compares sentences from bank reports with bank records. Work ONLY inside this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>/examD . Do NOT open, read or search any project files or any other folder: the point is that you have never seen how the tool works, so do not look, and ignore any project notes you may have been given.

Make 3 cases. For each case N (4, 5, 6) write two files:

1. caseN.csv : an ordinary export of one US bank account, business account, payment app or list of transfers, as a bank employee would download it. Invent it. 15 to 30 transactions over 3 to 12 weeks, dates between 2018 and 2025. Make the three exports look different from each other (column names, date style, how money in and out is shown, description style). All people and firms must be invented.

2. caseN.txt : 45 sentences, one per line, as an AI drafting tool would write them for the narrative of a suspicious activity report about that account: complete, fluent sentences that state who, what, when, where and how much. Vary them. Put a label and a bar in front of each sentence:
   T|  the export shows that everything in the sentence is true
   F|  the export shows that something in the sentence is false (one wrong fact: an amount, a date, a count, a total, a direction, a method, a name, a branch, an order of events, a range, an average, a balance ...)
   U|  the export cannot show it either way (motives, identity, where money came from, what it was for, what somebody said, other accounts, earlier reports ...); mix true-looking figures into about half of these
   About 20 T, 15 F and 10 U per case, in mixed order.

Check every T and F label by computing it from the CSV with a small script (keep it in a subfolder called check). If a sentence could fairly be read two ways, rewrite it so it cannot.

When done, answer with a short table: case, number of transactions, number of T, F, U, and any label you were unsure about.
````

## Whole paragraphs, where one sentence depends on another

````text
You are writing an exam for a tool that compares the paragraphs of bank reports with bank records. Work ONLY inside this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>/examE . Do NOT open, read or search any project files or any other folder: the point is that you have never seen how the tool works, so do not look, and ignore any project notes you may have been given.

Make 3 cases. For each case N (1, 2, 3) write two files:

1. caseN.csv : an ordinary export of one US bank account, as a bank employee would download it. Invent it. 20 to 35 transactions over 4 to 14 weeks, dates between 2018 and 2025, with several kinds of transactions (cash deposits at named branches, wires with names, checks, transfers, ATM withdrawals, card purchases). Let some amounts repeat. Make the three exports look different from each other (column names, date style, how money in and out is shown, description style). All people and firms must be invented.

2. caseN.txt : 16 paragraphs as they would stand in the "what happened" part of a suspicious activity report about that account, written by an experienced analyst. Each paragraph has 2 to 4 sentences, and at least one of them depends on what was said before it in the same paragraph ("These deposits totaled ...", "The largest was ...", "They were made at ...", "The funds were then wired ...", "The total amount was ...", "Two days later ..."). Natural professional prose, varied. Write one sentence per line, with a label and a bar in front of each, and leave one empty line between paragraphs. The label is about that sentence as a reader understands it in its paragraph:
   T|  the export shows that everything in the sentence is true
   F|  the export shows that something in the sentence is false. Let about half of these be figures that are true of something else, for example of the whole account or of another month, but not of what the paragraph is speaking of
   U|  the export cannot show it either way (motives, identity, where money came from, what it was for ...)
   Over the whole file about 50% T, 30% F and 20% U.

Check every T and F label by computing it from the CSV with a small script (keep it in a subfolder called check). If a sentence could fairly be read two ways, even in its paragraph, rewrite it so it cannot.

When done, answer with a short table: case, number of transactions, number of T, F, U, and any label you were unsure about.
````

## A newcomer tries the product cold

````text
You are trying a product for the first time. You know nothing about it, and nobody will explain it. Work only from the folder <NEW FOLDER OUTSIDE THE PROJECT>\newcomer . It contains:
- Argus\  : the product, as a newcomer would receive it (source folder with a README)
- report.txt : a draft report about a bank customer, written by a colleague
- statement.csv : that customer's bank statement, as exported by the bank

Your job, using the PRODUCT (not your own reading) to do the checking: find out whether report.txt is right according to statement.csv, and which statements in it are wrong or cannot be confirmed.

Rules:
- Start from the product's README, as a real newcomer would. Do not read its source code or tests unless you are completely stuck; if you do, say so and say why.
- Do not modify anything inside Argus\ except what its own install instructions create. Put any files you make into newcomer\work\ .
- Do not look in any other folder on this computer. Do not deploy, publish, commit, push or send anything anywhere.
- Create a virtual environment inside newcomer\work\ rather than installing into the system Python. Do not run the project's full test suite, Docker, or anything heavy: this is a laptop.
- Spend at most about 12 minutes. If you cannot reach the goal by then, stop and say so honestly.
- Do NOT do the comparison yourself and present it as the product's result. If the product did not tell you something, say that it did not.

Report back, briefly and concretely:
1. After reading only the first screen of the README: in one sentence, what do you think this product does, for whom, and why would they want it? How sure are you?
2. Every guess you had to make and every place you got stuck, in order, with the exact message or line that stopped you.
3. Did the product tell you whether the report is right? Quote its exact output. Which wrong statements did it point out, and which did it miss or stay silent about, as far as the product's own output shows?
4. Minutes until your first useful result (or "none").
5. Would you use it again tomorrow for the next report? Why or why not?
6. The three things that would have helped you most.
````
