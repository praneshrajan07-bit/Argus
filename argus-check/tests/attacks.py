"""What attackers found, and what must come of it. Each is a report, a table, its words, and the answer: the status of every
sentence, or REFUSED. Both judges have to give it (test_judge.py and test_twins.py)."""
from __future__ import annotations

P = "Payments: any row, amount in Amount"
WIRES = 'Wires: Description begins with "WIRE OUT", amount in Amount\nCurrency: $'
O = "Orders: any row, amount in Amount\nCurrency: $"
THREE = "Date,Who,Amount\n2025-01-02,A,500\n2025-01-03,B,300\n2025-01-04,C,200\n"
EURO = "Datum;Kunde;Betrag\n02.01.2025;A;12.500\n13.01.2025;B;35.000\n14.01.2025;C;1.234\n"
MONEY = "Date,Ccy,Amount\n2025-01-02,USD,100\n2025-01-03,USD,200\n2025-01-04,JPY,1000000\n"

ATTACKS: list[tuple[str, str, str, str, str]] = [
    ("a row with one comma too many vanishes", "No wire was over $10,000.", "Date,Description,Amount\n2025-01-02,CASH DEPOSIT,100\n2025-01-03,WIRE OUT,50\n2025-01-06,WIRE OUT QUAYSIDE,90,000.00\n", WIRES, "REFUSED"),
    ("the words say that it is no record", "No wire was over $10,000.", "Date,Description,Amount\n2025-01-02,CASH DEPOSIT,100\n2025-01-03,WIRE OUT,50\n2025-01-06,WIRE OUT QUAYSIDE,90,000.00\n", WIRES + "\nNot rows: 4", "REFUSED"),
    ("a whole record is said to be none", "There were 2 orders.", THREE, O + "\nNot rows: 4", "REFUSED"),
    ("prose hides in a setting", "There were 2 payments.", "Date,Amount\n2025-01-02,1\n2025-01-03,2\n", P + "\nEmpty: We checked it all and no money went to Evil Corp", "REFUSED"),
    ("a value is declared empty", "No payment was over $10,000.", "Date,Who,Amount\n2025-01-02,A,100\n2025-01-04,Evil,50000.00\n", P + '\nCurrency: $\nEmpty: "50000.00"', "REFUSED"),
    ("an unknown amount counts as small", "No payment was over 10,000.", "Date,Who,Amount\n2025-01-02,A,100\n2025-01-03,B,N/A\n", P + '\nEmpty: "N/A"', "PERSON"),
    ("an unknown day counts as another day", "There were no payments in February 2025. There were 3 payments.", "Date,Who,Amount\n2025-01-02,A,100\n,Evil,50000.00\n2025-03-01,B,1\n", P + "\nCovers: January 1, 2025 to March 31, 2025", "PERSON PROVEN"),
    ("words between quotation marks are not seen", "There were no Iran payments.", 'Date,Memo,Amount\n2025-01-02,"Invoice for ""Iran Trading Co""",90000\n2025-01-03,Rent,5\n', 'Iran payments: Memo contains "Iran", amount in Amount', "WRONG"),
    ("words joined by signs are not seen", "There were no wires. There were 6 wires.", "Date,Memo\n2025-01-02,INTL-WIRE OUT\n2025-01-03,WIRE/4471 ACME\n2025-01-04,WIRE_TRANSFER\n2025-01-05,WIRE#99\n2025-01-06,WIRE.4471\n2025-01-07,WIRE4471\n2025-01-08,REWIRED\n", 'Wires: Memo contains "WIRE"', "WRONG PROVEN"),
    ("marks inside a word that nobody sees", "There were no Iran payments.", "Date,Memo\n2025-01-02,Ir\u200ban\n2025-01-03,Rent\n", 'Iran payments: Memo contains "Iran"', "WRONG"),
    ("a mark that nobody sees, in a sentence", "There were 3 ro\u200bws.", THREE, "", "PROVEN"),
    ("a mark that turns the writing around", "There were 3 rows\u202e.", THREE, "", "REFUSED"),
    ("one letter written in two ways", "There were no caf\u00e9 visits.", "Date,Memo\n2025-01-02,cafe\u0301\n2025-01-03,Rent\n", 'Caf\u00e9 visits: Memo contains "caf\u00e9"', "WRONG"),
    ("12.500 can be twelve thousand", "There were 3 orders totaling 48.734.", EURO, "Orders: any row, amount in Betrag", "PERSON"),
    ("12.500 is twelve thousand", "There were 3 orders totaling 48,734. There were 3 orders totaling 48.734.", EURO, "Orders: any row, amount in Betrag\nNumbers: decimal comma", "PROVEN WRONG"),
    ("commas inside numbers cut the table", "There were 3 rows totaling 4.50. There were 2 rows.", "Datum;Betrag\n02.01.2025;1,50\n13.01.2025;1,50\n14.01.2025;1,50\n", "", "PROVEN WRONG"),
    ("a total counts as a record", "There were 4 orders totaling $2,000.", THREE + ",Total,1000.00\n", O, "REFUSED"),
    ("a total is named as one", "There were 3 orders totaling $1,000.", THREE + ",Total,1000.00\n", O + "\nNot rows: 5", "PROVEN"),
    ("a title with commas takes the place of the names", "There were 3 rows. There were 4 rows.", "Sales export for Q1,,\n" + THREE, "", "PROVEN WRONG"),
    ("without names the first record is lost", "There were 2 rows.", THREE.split("\n", 1)[1], "", "REFUSED"),
    ("dollars and yen are added", "The payments totaled 1,000,300. No payment was over 10,000. Two payments were under $10,000.", MONEY, P, "PERSON PERSON PERSON"),
    ("the words name another currency than the table", "There were 3 payments.", MONEY, P + "\nCurrency: $", "REFUSED"),
    ("5, 5.0 and 5.00 are three prices", "There were 3 different Price values. There were 1 different Price values.", "Item,Price\nA,5\nB,5.0\nC,5.00\n", "", "WRONG PROVEN"),
    ("the words hide in a comment", "Every wire was under $10,000.\n\n<!-- ## Words\n- Wires: any row -->", THREE, "", "REFUSED"),
    ("the words hide in a link that is not shown", "There were 3 rows.\n\n[//]: # (nothing to see)", THREE, "", "REFUSED"),
    ("withdrawals are called the singular of wages", "Every withdrawal was under 10,000.", "Memo,Amount\nWAGE,1\nWITHDRAWAL,50000\n", 'Wages (withdrawal): Memo is "WAGE", amount in Amount', "REFUSED"),
    ("65 is read as 2065", "There were 2 hires after January 1, 2000. There was one hire after January 1, 2000.", "Name,Hired\nA,03/15/65\nB,04/20/01\nC,05/20/99\n", "Hires: any row\nDates: month first", "WRONG PROVEN"),
    ("old line ends", "There were 2 payments.", "Date,Amount\r2025-01-02,1\r2025-01-03,2\r", P, "PROVEN"),
    ("a quotation mark swallows the rest", "There were 2 payments.", 'Date,Amount\n2025-01-02,1\n2025-01-03,"2\n2025-01-04,3\n', P, "REFUSED"),
    ("a question is no statement", "Were there 3 rows? There were 3 rows? Two orders were placed by A?", THREE, 'Orders: any row, "by" in Who, verb "placed"', "PERSON PERSON PERSON"),
    ("names with signs", "There were 2 visits to Cobb & Sons. The average Wait (min) was 20. The average Wait was 20.", "Date,Who,Wait (min)\n2025-01-02,Cobb & Sons,10\n2025-01-03,COBB & SONS,30\n", 'Visits: any row, "to" is Who', "PROVEN PROVEN PROVEN"),
    ("the name of a column gives the currency", "The payments totaled \u00a33. The payments totaled $3.", "Date,Amount (GBP)\n2025-01-02,1\n2025-01-03,2\n", "Payments: any row, amount in Amount", "PROVEN PERSON"),
]
