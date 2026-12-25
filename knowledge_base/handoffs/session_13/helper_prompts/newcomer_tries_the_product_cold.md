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