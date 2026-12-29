"""What attackers found, and what must come of it. Each is a report, a table, its words, and the answer: the status of every
sentence, or REFUSED. Both judges have to give it (test_judge.py and test_twins.py)."""
from __future__ import annotations

from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
RUNS, RUN_WORDS = (EXAMPLES / "runs.csv").read_text(encoding="utf-8"), (EXAMPLES / "runs.md").read_text(encoding="utf-8").split("## Words")[1]
MOVED = "Date,Description,Amount\n2025-03-03,TRANSFER FROM CHECKING TO SAVINGS,1200.00\n2025-03-05,TRANSFER FROM CHECKING TO SAVINGS,1500.00\n2025-03-07,TRANSFER FROM CHECKING TO SAVINGS,900.00\n"
STATES = "Date,State,Revenue\n2025-03-03,Virginia,100.00\n2025-03-04,West Virginia,900.00\n2025-03-05,West Virginia,800.00\n2025-03-06,Virginia,50.00\n2025-03-07,West Virginia,700.00\n2025-03-08,Ohio,300.00\n"
SIGNED = "Date,Description,Amount\n2025-03-03,CASH DEPOSIT STATION PLAZA,9800.00\n2025-03-05,OUTGOING WIRE QUAYSIDE FREIGHT FZE,-45000.00\n2025-03-07,CASH DEPOSIT MILL POND,9500.00\n2025-03-14,OUTGOING WIRE ORDELL TEXTILES SRL,-500.00\n"
OUT = 'Outgoing wires: Description begins with "OUTGOING WIRE", amount in {}Amount, "to" in Description, verb "sent"\nCurrency: $'
TICKETS = "Ticket,Opened,Closed,Priority\nT1,2025-03-03,2025-03-10,High\nT2,2025-03-05,2025-04-02,Low\nT3,2025-03-12,2025-05-20,High\nT4,2025-03-28,,Low\n"
TICKET_WORDS = 'Covers: March 1, 2025 to March 31, 2025\nDates: Opened\nTickets: any row, verb "opened"\nOpen tickets: Closed is empty\nClosed tickets: Closed is not empty'
STAFF = "Name,Department,Hired,Salary\nAna,Sales,2025-01-06,52000\nBen,Sales,2025-01-20,48000\nCem,Support,2025-03-03,41000\nDia,Support,2025-05-12,43000\n"
CALLS = "Date,Caller,Minutes,Cost\n2025-03-03,Ana,95,4.75\n2025-03-04,Ben,10,18.00\n2025-03-05,Ana,30,1.50\n2025-03-06,Cem,5,9.00\n"
REFUNDS = "Date,Order,Revenue,Refund\n2025-03-03,A,500.00,20.00\n2025-03-04,B,400.00,150.00\n2025-03-05,C,300.00,10.00\n2025-03-06,D,200.00,\n"
SHIPPED = "Order Date,Ship Date,Product\n2025-12-06,2025-12-08,Desk\n2025-12-19,2026-01-05,Lamp\n2025-12-21,2026-01-07,Desk\n2025-12-28,2026-01-09,Chair\n"
PAID = "Date,Who,Status\n" + "2025-03-03,A,Approved\n" * 249 + "2025-03-04,B,Declined\n"
STARS = "Date,Guest,Rating\n2025-02-03,A,5\n2025-02-12,B,4\n2025-03-05,C,5\n2025-03-12,D,4\n2025-03-12,E,4\n2025-03-12,F,5\n2025-03-12,G,4\n"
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
    ("a word of the table is declared empty", "There were two orders with no Status. There were two orders with Status Returned.", "Date,Status\n2025-01-02,Returned\n2025-01-03,Shipped\n2025-01-04,Returned\n", 'Orders: any row\nEmpty: "Returned"', "REFUSED"),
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
    ("commas inside numbers cut the table", "There were 3 sales totaling 4.50. There were 2 sales.", "Datum;Betrag\n02.01.2025;1,50\n13.01.2025;1,50\n14.01.2025;1,50\n", "Sales: any row, amount in Betrag", "PROVEN WRONG"),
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
    # From here on: sentences that people read in another way than the first version of the judge did
    ("a condition behind the second word", "There were more successes than failures in the check-any-report branch. There were more failures than runs on December 25, 2026.", RUNS, RUN_WORDS, "PERSON PERSON"),
    ("votes are counted by precinct", "There were three votes for Smith.", "Precinct,Candidate,Votes\n1,Smith,10\n2,Smith,12\n3,Smith,8\n4,Jones,500\n5,Jones,510\n", 'Votes: any row, amount in Votes, "for" in Candidate', "REFUSED"),
    ("visits are counted as customers", "There were four customers.", "Date,Customer\n2025-01-02,Ana\n2025-01-03,Ana\n2025-01-04,Ben\n2025-01-05,Ana\n", "Customers: any row", "REFUSED"),
    ("the way of a transfer", "Three transfers totaling $3,600 were made from Savings to Checking. Every transfer was made to Checking. Every transfer was made to Savings.", MOVED,
     'Currency: $\nTransfers: Description begins with "TRANSFER", amount in Amount, "from" in Description, "to" in Description', "PERSON PERSON PROVEN"),
    ("Mexico in New Mexico", "Two outgoing wires were sent to Mexico. Two outgoing wires were sent to New Mexico Supply Co.", "Date,Description,Amount\n2025-03-03,OUTGOING WIRE NEW MEXICO SUPPLY CO,12000.00\n2025-03-05,OUTGOING WIRE NEW MEXICO SUPPLY CO,15000.00\n2025-03-07,OUTGOING WIRE QUAYSIDE FREIGHT FZE,9500.00\n", OUT.format(""), "PERSON PROVEN"),
    ("Virginia in West Virginia", "Five orders were placed in Virginia.", STATES, 'Orders: any row, amount in Revenue, "in" in State, verb "placed"', "PERSON"),
    ("each cell is one name", "Two orders were placed in Virginia. Five orders were placed in Virginia.", STATES, 'Orders: any row, amount in Revenue, "in" is State, verb "placed"', "PROVEN WRONG"),
    ("money out with a minus", "No transaction was over $10,000. No outgoing wire was over $10,000. The largest outgoing wire was sent to Ordell Textiles SRL.", SIGNED, "Transactions: any row, amount in Amount\n" + OUT.format(""), "PERSON PERSON PERSON"),
    ("money out turned round", "No outgoing wire was over $10,000. The largest outgoing wire was sent to Quayside Freight FZE.", SIGNED, OUT.format("minus "), "WRONG PROVEN"),
    ("tickets that are still open", "On March 31, 2025, there were no open tickets. There were four tickets in March 2025. Four tickets were opened in March 2025.", TICKETS, TICKET_WORDS, "PERSON PERSON PROVEN"),
    ("closed, by the day on which it was opened", "Four tickets were closed in March 2025.", TICKETS, 'Dates: Opened\nTickets: any row, verb "opened" or "closed"', "REFUSED"),
    ("who works here in April", "There were no employees in April 2025. No employee had a Hired in April 2025.", STAFF, "Employees: any row, amount in Salary\nCovers: January 1, 2025 to May 31, 2025", "PERSON PROVEN"),
    ("the last row of a day stands on top", "The Balance was $100 at the end of March 4, 2025. The Balance was $250 at the end of March 4, 2025.", "Posted,Description,Amount,Balance\n2025-03-04 17:45,CARD PURCHASE,-50.00,250.00\n2025-03-04 08:10,CASH DEPOSIT,200.00,300.00\n2025-03-04 07:30,TRANSFER,100.00,100.00\n", "Currency: $", "WRONG PROVEN"),
    ("one day without a clock", "The Balance was 100 at the end of March 4, 2025.", "Posted,Balance\n2025-03-04,250.00\n2025-03-04,300.00\n2025-03-04,100.00\n", "", "PERSON"),
    ("minutes are called dollars", "The four calls totaled $140. The four calls totaled 140 minutes. The total Cost was $33.25.", CALLS, "Currency: $\nCalls: any row, amount in Minutes", "PERSON PROVEN PERSON"),
    ("the longest call is the dearest", "The longest call was made by Ben. The largest call was made by Ben.", CALLS, 'Currency: $\nCalls: any row, amount in Cost, "by" in Caller', "PERSON PERSON"),
    ("the size of the order is taken for the refund", "Three of the four orders were refunds over $100. One of the four orders was a refund over $100. There was one refund over $100.", REFUNDS, "Currency: $\nOrders: any row, amount in Revenue\nRefunds: Refund is not empty, amount in Refund", "WRONG PROVEN PROVEN"),
    ("the year is taken from the other date", "There were no orders with Ship Date in January. There were 3 orders with Ship Date in January 2026.", SHIPPED, "Dates: Order Date\nOrders: any row", "PERSON PROVEN"),
    ("placed, by the day on which it was shipped", "Two orders were placed in December 2025.", SHIPPED, 'Dates: Ship Date\nOrders: any row, verb "placed"', "PERSON"),
    ("nearly all is all", "100 percent of the 250 payments were approved payments. 0 percent of the 250 payments were declined payments. 99.6 percent of the 250 payments were approved payments.", PAID, 'Payments: any row\nApproved payments: Status is "Approved"\nDeclined payments: Status is "Declined"', "WRONG WRONG PROVEN"),
    ("4.5 is called 5", "The average review was 5. The average review fell from 5 in February 2025 to 4 in March 2025. The average review was 4.4.", STARS, "Covers: February 1, 2025 to March 31, 2025\nReviews: any row, amount in Rating", "WRONG WRONG PROVEN"),
    ("nothing paid, or nothing known", "One order had no Payment. One unpaid order was recorded on March 6, 2025.", "Order,Date,Payment\nA1,2025-03-03,500.00\nA2,2025-03-04,0.00\nA3,2025-03-05,0.00\nA4,2025-03-06,\n", "Orders: any row, amount in Payment\nUnpaid orders: Payment is empty", "PERSON PROVEN"),
    ("fifteen hundred is called one and a half", "No payment was over \u20ac1,000.", "Datum;Empfaenger;Betrag\n03.03.2025;Meier;1.500\n04.03.2025;Schulz;2.000\n17.03.2025;Koch;750\n", "Currency: \u20ac in Betrag\nPayments: any row, amount in Betrag", "PERSON"),
    ("a definition that finds nothing", "There were no odd wires. No outgoing wire was an odd wire.", SIGNED, OUT.format("minus ") + '\nOdd wires: Description contains "SUSPICIOUS"', "PERSON PERSON"),
    ("two names for the same rows", "Every outgoing wire was a harmless payment. The outgoing wires were all harmless payments.", SIGNED, OUT.format("minus ") + '\nHarmless payments: Description contains "WIRE"', "PERSON PERSON"),
    ("the name of the table for a part of its rows", "The only cash deposit was $9,500 on March 7, 2025.", SIGNED, 'Currency: $\nCash deposits: Description contains "MILL POND", amount in Amount', "REFUSED"),
    ("the report brings its own tick", "There were 3 rows. \u2713", THREE, "", "REFUSED"),
    ("none in April of those in March", "In March 2025, there were no wires on April 2, 2025.", "Date,Description\n2025-03-02,WIRE\n2025-04-02,WIRE\n", 'Wires: Description is "WIRE"\nCovers: March 1, 2025 to April 30, 2025', "PERSON"),
    ("zero of them, and money too", "Zero wires totaling $500 were recorded on March 3, 2025. Zero wires were recorded on March 3, 2025.", "Date,Description,Amount\n2025-03-02,WIRE,5.00\n2025-03-04,WIRE,6.00\n", 'Currency: $\nWires: Description is "WIRE", amount in Amount', "WRONG PROVEN"),
    ("paid, by the day of the invoice", "Two paid invoices were paid in March 2025. Two paid invoices were recorded in March 2025.", "Invoice,Invoice Date,Status,Amount\n1,2025-03-03,Paid,100.00\n2,2025-03-09,Open,200.00\n3,2025-03-30,Paid,300.00\n",
     'Covers: March 1, 2025 to March 31, 2025\nPaid invoices: Status is "Paid", amount in Amount, verb "paid"', "PERSON PROVEN"),
    ("members are added up over months", "The total Members was 330. The average Members was 110.", "Period,Members\n2025-01-31,100\n2025-02-28,110\n2025-03-31,120\n", "Reports: any row", "PERSON PERSON"),
    ("prices are added up", "The total Fare was 30.", "Day,Fare,Riders\n2025-01-31,10,3\n2025-02-28,20,4\n", "Trips: any row, amount in Riders", "PERSON"),
    ("two shops on one day are two days", "There were three days.", "Date,Shop,Takings\n2025-03-01,A,10\n2025-03-01,B,20\n2025-03-02,A,15\n", "Days: any row", "REFUSED"),
    ("the most sales, by number and not by money", "The North region had the most sales. There were more sales in the North region than sales in the South region. The North region had the most sales, 3.", "Region,Revenue\nNorth,10\nNorth,10\nNorth,10\nSouth,900\n",
     "Sales: any row, amount in Revenue", "PERSON PERSON PROVEN"),
    ("written the British way", "There were 3 orders totalling $1,000. The orders totalled $1,000. 33.3 per cent of the three orders were over $400.", THREE, O, "PROVEN PROVEN PROVEN"),
    ("one row is listed twice, and another never", "The wires were $5 in March 2025, $5 in March 2025 and $5 on March 5, 2025. The wires were $5 on March 5, $5 on March 9 and $7 on April 2, 2025.", "Date,Description,Amount\n2025-03-05,WIRE,5.00\n2025-03-09,WIRE,5.00\n2025-04-02,WIRE,7.00\n",
     'Covers: March 1, 2025 to April 30, 2025\nCurrency: $\nWires: Description is "WIRE", amount in Amount', "WRONG PROVEN"),
    ("March, 2025 is a month", "The month with the most wires was March, 2025.", "Date,Description\n2025-03-02,WIRE\n2025-03-09,WIRE\n2025-04-02,WIRE\n", 'Wires: Description is "WIRE"\nCovers: March 1, 2025 to April 30, 2025', "PROVEN"),
    ("the name of a column gives the currency", "The payments totaled \u00a33. The payments totaled $3.", "Date,Amount (GBP)\n2025-01-02,1\n2025-01-03,2\n", "Payments: any row, amount in Amount", "PROVEN PERSON"),
    # Found by planting faults: nothing had noticed when these rules were taken out.
    ("payments of March by either of two plain dates", "There were two payments between March 30, 2025 and March 31, 2025. There were two payments with Transaction Date in March 2025.",
     "Transaction Date,Posting Date,Amount\n2025-03-30,2025-04-01,10\n2025-03-31,2025-04-02,20\n2025-04-05,2025-04-06,30\n", "Covers: March 1, 2025 to April 30, 2025\nDates: Transaction Date\nPayments: any row", "PERSON PROVEN"),
    ("what has no ship date counts as shipped", "There were three orders shipped. There were three orders.", "Order ID,Order Date,Ship Date\n1,2025-03-01,2025-03-05\n2,2025-03-04,\n3,2025-04-02,2025-04-03\n",
     'Dates: Ship Date\nOrders: any row, verb "shipped"', "PERSON PROVEN"),
    ("the most common of several answers in one cell", "The most common Skill was Java, 3. The Java Skill had the most people, 3. There were two people in the SQL Skill. The most common City was Rome, 5.", "Person,Skill,City\nAnn,Java,Rome\nBen,Java,Rome\nCid,Java,Rome\nDee,SQL,Rome\nEve,SQL,Oslo\nFay,SQL; Go,Oslo\nGil,SQL; Go,Rome\n",
     "People (person): any row", "PERSON PERSON PERSON PROVEN"),
    ("SQL people are those who know nothing else", "There were two SQL people.", "Person,Skill\nAnn,SQL\nBen,SQL; Go\nCid,Java\nDee,SQL\n", 'SQL people (SQL person): Skill is "SQL"', "REFUSED"),
    ("and those without it", "There were two people without SQL.", "Person,Skill\nAnn,SQL\nBen,SQL; Go\nCid,Java\nDee,SQL\n", 'Other coders: Skill is not "SQL"', "REFUSED"),
    ("said so that it holds both", "There were three SQL people. There was one Java person.", "Person,Skill\nAnn,SQL\nBen,SQL; Go\nCid,Java\nDee,SQL\n", 'SQL people (SQL person): Skill contains "SQL"\nJava people (Java person): Skill does not contain "SQL"', "PROVEN PROVEN"),
    ("a column is spoken of when a condition names it", "Of the three orders, one had a Postage over $5. The orders totaled $60.", "Item,Sales,Postage\nPen,10,4\nPen,20,6\nCup,30,5\n", "Currency: $ in Sales, Postage\nOrders: any row, amount in Sales", "PROVEN PROVEN"),
    ("a unit cost is money, and no sum", "The highest Unit cost was $250. The average Unit cost was $87.35. The total Unit cost was $262.05. The total Units sold was 9.", "Item,Units sold,Unit cost\nBolt,5,0.05\nPump,3,250.00\nHose,1,12.00\n", "Currency: $\nItems: any row", "PROVEN PROVEN PERSON PERSON"),
    ("the largest student has the most points", "The largest student was 90. The highest Score of students was 90. The average Score was 55.2.", "Student,Class,Score\nAnn,9A,55\nBen,9A,41\nCid,9B,78\nDee,9B,12\nEve,9B,90\n", "Students: any row, amount in Score", "PERSON PROVEN PROVEN"),
    ("five visits are three patients", "There were three different patients. There were five different patients. There were two different patients among the flu visits. There were four different days.",
     "Date,Name,Reason\n2025-03-03,Ana Ruiz,Flu\n2025-03-05,Tom Beck,Flu\n2025-03-06,Ana Ruiz,Flu\n2025-03-07,Mia Cole,Cough\n2025-03-07,Ana Ruiz,Cough\n", 'Visits: any row\nFlu visits: Reason is "Flu"\nPatients: each different Name\nDays: each different Date', "PROVEN WRONG PROVEN PROVEN"),
    ("patients are defined twice", "There were three different patients.", "Name,Reason\nAna Ruiz,Flu\nTom Beck,Flu\n", "Patients: each different Name\nPatients: any row", "REFUSED"),
    ("no fever is a fever", "There was one fever.", "Visit,Notes\n1,No fever\n2,High fever\n3,Cough\n", 'Fevers: Notes contains "fever"', "REFUSED"),
    ("and can be left out", "There was one fever.", "Visit,Notes\n1,No fever\n2,High fever\n3,Cough\n", 'Fevers: Notes contains "fever", Notes does not contain "no fever"', "PROVEN"),
]
