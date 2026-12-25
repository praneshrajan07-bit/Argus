You are writing test material for a tool that compares sentences from bank reports with bank records. Work ONLY inside this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>/practice4 . Do NOT open, read or search any project files or any other folder: the point is that you have never seen how the tool works, so do not look, and ignore any project notes you may have been given.

Make 5 cases. For each case N (10, 11, 12, 13, 14) write two files:

1. caseN.csv : an ordinary export of ONE bank account as a real US bank or credit union would let a customer download it. Invent it. 12 to 25 transactions over 3 to 10 weeks, dates between 2018 and 2025. Make the five exports look different from each other (different column names, date styles, ways to show money in and out, description styles). Different stories: cash structuring, money mule with person-to-person payments, wires in and out, checks, business account with card sales, and so on. All people and firms must be invented.

2. caseN.txt : 40 sentences, one per line, each one TRUE: everything in it is shown by the export. Write them as different bank investigators would in the narrative of a suspicious activity report: some short, some long, some clumsy, some polished. Every sentence must contain at least one checkable fact (amount, date, count, total, average, range, name, branch, method, direction, order of events, balance). Vary the wording and the sentence structure as much as you can; do not reuse a pattern more than twice within a case. Do not include anything the export does not show: no motives, no opinions, no background about the customer, no words such as "suspicious" or "structured".
   Put "T|" in front of each sentence.

Check every sentence by computing it from the CSV with a small script (keep it in a subfolder called check). If a sentence could fairly be read two ways, rewrite it so it cannot.

When done, answer with a short table: case, number of transactions, number of sentences, and any sentence you were unsure about.