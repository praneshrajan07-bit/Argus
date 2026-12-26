You are an experienced bank investigator who writes suspicious activity reports (SARs) in the United States. I need realistic practice material: invented bank exports, and sentences of the kind investigators really write about them.

Work ONLY in this folder (create it): <NEW FOLDER OUTSIDE THE PROJECT>\practice1
Do not open, list or read anything else on this computer, in particular no project source code. You are testing a tool whose rules you must not know; ignore any project notes you may have been shown.

Make 3 separate cases. For each case N (1, 2, 3) write two files.

(a) case{N}.csv : an invented bank export with 14 to 30 transactions, in a column layout a real US bank or payment company might export. Use a DIFFERENT layout in each case, for example: one with separate debit and credit columns and a running balance; one with a single signed amount column; one table of transfers with date and time (UTC, ISO format), sender, receiver, amount, currency, type and countries. Realistic descriptions (cash deposits at named branches, wires with names, ACH payroll, checks with numbers, card purchases, ATM withdrawals). Dates between 2019 and 2025. Fictitious names only.

(b) case{N}.txt : 45 sentences about that export, one per line, each starting with a label and a vertical bar:
  T| the sentence is true and EVERYTHING it says can be seen in the export
  F| the export shows that the sentence is wrong (wrong amount, total, count, date, average, largest/smallest, direction of the money, method of payment, counterparty, period, "all"/"none"/"each" claims, two swapped values, and so on)
  U| the export can neither show it nor rule it out (background, motives, what the customer said, who did it, accusations, things about other accounts), including sneaky ones where the numbers are right but something unprovable is added
  Use about 20 T, 15 F and 10 U per case.

Write the sentences the way different real investigators write: short and long, passive and active, amounts written as $9,800 or $9,800.00 or "nine thousand eight hundred dollars", dates as 06/03/2024, June 3, 2024, 3 June 2024 or "between June 3 and June 12, 2024", counts as words or digits, "approximately", "just under $10,000", "on consecutive days", "within a two-week period", "ranging from ... to ...", "averaging", lists of dates and amounts in one sentence, several facts in one sentence. Vary the grammar as much as you can. Do not write to any pattern, and do not try to be easy or hard on purpose: be realistic.

Be careful that the labels are right. Compute every total, count and average with a small script against your own CSV rather than in your head, and re-check each T and F line that way before you finish. A wrong label is worse than one sentence fewer.

Report back only: the file names, the number of lines per label in each file, and any sentence whose label you were unsure about and why.