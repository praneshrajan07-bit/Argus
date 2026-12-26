You are writing test material for a tool that compares sentences from bank reports with bank records. Work ONLY inside this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>/practice2 . Do NOT open, read or search any project files or any other folder: the point is that you have never seen how the tool works, so do not look, and ignore any project notes you may have been given.

Make 3 cases. For each case N (4, 5, 6) write two files:

1. caseN.csv : an ordinary bank export as a real US bank or a payment company would let a customer download it. Invent it. 15 to 30 transactions over 3 to 10 weeks, dates between 2018 and 2025. Make the three exports look different from each other (different column names, different ways to show money in and out, different description styles; at least one with messy real-life descriptions with reference numbers and abbreviations). Include cash activity in at least two of them, and wires, checks, ACH, card or person-to-person payments as fits. All people and firms must be invented.

2. caseN.txt : 45 sentences, one per line, as a bank investigator at a community bank or credit union would write them in the narrative part of a suspicious activity report about that account. Write the way such people really write: sometimes long, sometimes clumsy, with background phrases mixed in; vary the wording a lot; do not reuse one sentence pattern. Put a label and a bar in front of each sentence:
   T|  the export shows that everything in the sentence is true
   F|  the export shows that something in the sentence is false (change one fact: an amount, a date, a count, a total, a direction, a method, a name, a branch, an order of events, a range, an average ...)
   U|  the export cannot show it either way (motives, identity of the person at the counter, where money came from, what it was for, what somebody said, other accounts, earlier reports ...); mix true-looking figures into about half of these
   About 20 T, 15 F and 10 U per case, in mixed order.

Check every T and F label by computing it from the CSV with a small script (keep the script in a subfolder called check). A sentence is T only if every part of it is shown by the export. If a sentence could fairly be read two ways, rewrite it so it cannot.

When done, answer with a short table: case, number of transactions, number of T, F, U, and any label you were unsure about.