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