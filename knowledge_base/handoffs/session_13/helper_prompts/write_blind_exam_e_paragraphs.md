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
