You are writing test material for a tool that compares sentences from bank reports with bank records. Work ONLY inside this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>/practice5 . Do NOT open, read or search any project files or any other folder: the point is that you have never seen how the tool works, so do not look, and ignore any project notes you may have been given.

Make 3 cases. For each case N (15, 16, 17) write two files:

1. caseN.csv : an ordinary export of one bank account (or one payment-app account) as a real US provider would let a customer download it. Invent it. 15 to 30 transactions over 3 to 12 weeks, dates between 2018 and 2025. Make the exports look different from each other. All people and firms must be invented.

2. caseN.txt : 45 sentences, one per line, as they would stand in the narrative of a suspicious activity report about that account. Imagine three different writers, 15 sentences each: a terse ex-police investigator, a careful junior analyst who writes long sentences, and an AI drafting tool. Put a label and a bar in front of each sentence:
   T|  the export shows that everything in the sentence is true
   F|  the export shows that something in the sentence is false (one wrong fact: an amount, a date, a count, a total, a direction, a method, a name, a branch, an order of events, a range, an average, a balance ...)
   U|  the export cannot show it either way (motives, identity, where money came from, what it was for, what somebody said, other accounts, earlier reports ...); mix true-looking figures into about half of these
   About 22 T, 13 F and 10 U per case, in mixed order. Vary the wording and sentence structure as much as you can.

Check every T and F label by computing it from the CSV with a small script (keep it in a subfolder called check). If a sentence could fairly be read two ways, rewrite it so it cannot.

When done, answer with a short table: case, number of transactions, number of T, F, U, and any label you were unsure about.