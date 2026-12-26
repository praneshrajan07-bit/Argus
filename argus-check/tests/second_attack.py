"""What a second attacker found, after the first attack had been repaired: 61 ordinary tables, most of them with honest
definitions, with 83 false sentences that were proven and 35 true ones that were called wrong. Its verdict was that lists of
words close the example and not the class. Since then a sentence is left to a person when the table does not show what a
row, a cell or a date stands for.

Every case: (number, title, table, words, sentences), and for each sentence what a careful reader answers. F may never be
proven, T may never be called wrong. Both may go to a person, and a definition may be refused."""
from __future__ import annotations

Case = tuple[str, str, str, str, tuple[tuple[str, bool], ...]]
CASES: list[Case] = []


def case(number: str, title: str, table: str, words: str, *sentences: tuple[str, bool]) -> None:
    CASES.append((number, title, table, words, sentences))


F, T = False, True   # F: false of the table in the way a reader takes it, T: true of the table

# ---- signs that the comparison throws away
case("01", "Grades A+, A- and A are one grade", """Student,Grade
Anna,A+
Ben,A-
Carl,A
Dora,B
Emil,B""", "Students: any row", ("Three students had Grade A.", F), ("The most common Grade was A, 3.", F), ("There were two different Grade values.", F),
     ("One student had Grade A.", T), ("The most common Grade was B, 2.", T), ("There were four different Grade values.", T))
case("02", "Blood types O- and O+ are one type", """Donor,Blood Type
1,O-
2,O+
3,O+
4,A+""", 'Universal donors: Blood Type is "O-"', ("There were three universal donors.", F), ("There was one universal donor.", T))
case("03", "A vote of -1 is an approval", """Reviewer,Vote
Ann,+1
Bob,-1
Cid,-1""", 'Approvals: Vote is "+1"', ("There were three approvals.", F), ("There was one approval.", T))
case("04", "Age groups <30 and 30+ are one group", """Person,Age Group
1,<30
2,30+
3,30+""", 'Young people (young person): Age Group is "<30"', ("There were three young people.", F), ("There was one young person.", T))
# ---- "most" counts rows, whatever the word is a measure of
case("05", "Most revenue by number of rows", """Date,Region,Revenue
2025-01-05,North,100.00
2025-01-19,North,120.00
2025-02-20,South,9000.00""", """Covers: January 1, 2025 to February 28, 2025
Currency: $
Revenue: any row, amount in Revenue""", ("The North region had the most revenue.", F), ("The month with the most revenue was January 2025.", F),
     ("The South region had the most revenue.", T), ("The month with the most revenue was February 2025.", T), ("Revenue totaled $9,220.", T))
case("06", "Most votes by number of districts", """District,Candidate,Valid Votes
1,Smith,100
2,Smith,120
1,Jones,5000""", "Votes: any row, amount in Valid Votes", ("The Smith candidate had the most votes.", F), ("The Jones candidate had the most votes.", T), ("Votes totaled 5,220.", T))
case("07", "Most downtime by number of incidents", """Date,System,Minutes
2025-03-02,Mail,5
2025-03-09,Mail,4
2025-04-11,Shop,480""", """Covers: March 1, 2025 to April 30, 2025
Downtime: any row, amount in Minutes""", ("The Mail system had the most downtime.", F), ("The month with the most downtime was March 2025.", F), ("The Shop system had the most downtime.", T), ("Downtime totaled 489 minutes.", T))
# ---- one row holds several things
case("08", "Two rows are seven laptops", """Date,Product,Quantity,Revenue
2025-03-02,Laptop,5,6000.00
2025-03-09,Laptop,2,2400.00
2025-03-20,Mouse,1,15.00""", """Covers: March 1, 2025 to March 31, 2025
Currency: $
Laptops: Product is "Laptop", amount in Revenue, verb "sold\"""", ("Two laptops were sold in March 2025.", F), ("There were two laptops totaling $8,400.", F), ("The average laptop was $4,200.", F), ("Seven laptops were sold in March 2025.", T))
# ---- money
case("09", "Yen and dollars in one total, no words at all", """Date,Item,Amount,Currency
2025-03-01,Hotel Tokyo,42000.00,JPY
2025-03-02,Taxi,60.00,USD
2025-03-07,Flight,900.00,USD""", "", ("The total Amount was $42,960.", F), ("The highest Amount was $42,000.", F), ("The average Amount was $14,320.", F))
case("10", "A currency code that is not in the list", """Date,Item,Amount,Currency
2025-06-01,Hotel Reykjavik,45000.00,ISK
2025-06-02,Taxi,60.00,USD
2025-06-04,Flight,900.00,USD""", """Currency: $
Expenses: any row, amount in Amount""", ("There were three expenses totaling $45,960.", F), ("The largest expense was $45,000 on June 1, 2025.", F))
case("11", "Cents called dollars", """Date,Customer,Amount (cents)
2025-03-01,Ann,1999
2025-03-02,Bob,2500""", """Currency: $
Payments: any row, amount in Amount""", ("There were two payments totaling $4,499.", F), ("The total Amount was $4,499.", F), ("There were two payments totaling $44.99.", T))
case("12", "Thousands left out", """Department,Budget ($000)
Police,5200
Schools,8100""", "", ("The total Budget was $13,300.", F), ("The total Budget was $13.3 million.", T))
# ---- time
case("13", "Shipped in March, by the order date", """Order,Order Date,Ship Date,Status
1,2025-03-05,2025-04-02,Shipped
2,2025-03-12,2025-03-15,Shipped
3,2025-03-28,2025-04-03,Shipped""", """Dates: Order Date
Covers: March 1, 2025 to April 30, 2025
Orders: any row, verb "shipped\"""", ("Three orders were shipped in March 2025.", F), ("One order was shipped in March 2025.", T), ("The orders were all shipped in March 2025.", F))
case("14", "Open tickets fall while the pile grows", """Ticket,Reported,Status
T1,2025-03-02,Open
T2,2025-03-20,Open
T3,2025-04-11,Open""", """Covers: March 1, 2025 to April 30, 2025
Open tickets: Status is "Open\"""", ("The number of open tickets fell from 2 in March 2025 to 1 in April 2025.", F), ("In April 2025, there was one open ticket.", F), ("The number of open tickets rose from 2 in March 2025 to 3 in April 2025.", T))
case("15", "A guest who is there and is not", """Guest,Arrival,Nights
Ann,2025-03-03,5
Bob,2025-03-09,2""", "Guests: any row", ("There were no guests on March 5, 2025.", F))
case("16", "Subscribers fall while they grow", """Name,Signup Date
A,2025-01-03
B,2025-01-09
C,2025-02-11""", """Covers: January 1, 2025 to February 28, 2025
Subscribers: any row""", ("The number of subscribers fell from 2 in January 2025 to 1 in February 2025.", F))
case("17", "Paid invoices in March, by the invoice date", """Invoice,Invoice Date,Payment Date,Status,Amount
1001,2025-02-05,2025-03-02,Paid,1000.00
1002,2025-03-12,2025-04-15,Paid,200.00
1003,2025-03-28,2025-03-30,Paid,300.00""", """Dates: Invoice Date
Covers: February 1, 2025 to April 30, 2025
Currency: $
Paid invoices: Status is "Paid", amount in Amount""", ("In March 2025, there were two paid invoices totaling $500.", F))
case("18", "Payments that only have an invoice date", """Invoice,Invoice Date,Status,Amount
1001,2025-03-05,Paid,1000.00
1002,2025-03-31,Paid,200.00""", """Covers: March 1, 2025 to April 30, 2025
Currency: $
Payments: Status is "Paid", amount in Amount, verb "received\"""", ("Two payments totaling $1,200 were received in March 2025.", F), ("There were no payments in April 2025.", F))
case("19", "A refund 67 days after its purchase", """Date,Type,Order,Amount
2025-01-04,Purchase,A1,90.00
2025-03-10,Purchase,A2,60.00
2025-03-12,Refund,A1,90.00""", """Purchases: Type is "Purchase"
Refunds: Type is "Refund\"""", ("Every refund was made within 14 days after a purchase.", F))
# ---- largest, longest, highest: of what?
case("20", "The largest house is the dearest", """Sold,Address,Square Feet,Price
2025-03-02,4 Hill Rd,3200,450000
2025-03-09,9 Bay St,1100,900000""", """Currency: $
Houses: any row, amount in Price, verb "sold\"""", ("The largest house was $900,000.", F), ("The largest house was $450,000.", T), ("The largest house was sold on March 9, 2025.", F))
case("21", "Minutes late are the length of the flight", """Flight,Duration,Minutes Late
LH1,480,95
LH2,510,5""", "Flights: any row, amount in Minutes Late", ("The longest flight was 95 minutes.", F), ("The average flight was 50 minutes.", F), ("The average flight was 50 minutes late.", T))
case("22", "First place is the lowest", """Runner,Place
Ann,1
Bob,2
Cid,3""", "", ("The highest Place was 3.", F), ("The highest Place was 1.", T))
# ---- how things stood
case("23", "The stock is that of the last product", """Date,Product,Stock
2025-03-05,Chairs,120
2025-03-05,Lamps,75
2025-03-05,Tables,40
2025-03-06,Chairs,110""", "", ("The Stock was 40 at the end of March 5, 2025.", F), ("The Stock was 235 at the end of March 5, 2025.", T))
case("24", "The revenue at the end of March is the last order", """Date,Customer,Revenue
2025-03-05,Ann,500.00
2025-03-12,Bob,2300.00
2025-03-31,Cid,120.00""", "Currency: $", ("The Revenue was $120 at the end of March 31, 2025.", F), ("The Revenue was $2,920 at the end of March 31, 2025.", T))
case("25", "The same ten people three times", """Date,Headcount
2025-01-31,10
2025-02-28,10
2025-03-31,11""", "", ("The total Headcount was 31.", F))
# ---- lines that are no records, rows that are not one thing
case("26", "Sub-totals called Total North", """Store,Sales
Oslo,100.00
Bergen,200.00
Total North,300.00
Rome,400.00
Total South,400.00""", """Currency: $
Stores: any row, amount in Sales""", ("There were five stores totaling $1,400.", F), ("The total Sales was $1,400.", F), ("There were three stores totaling $700.", T))
case("27", "The footer of a spreadsheet is an order", """Date,Customer,Amount
2025-03-01,Ann,100.00
2025-03-02,Bob,150.00
Printed by the finance team,,""", "Orders: any row", ("There were three orders.", F), ("There were two orders.", T))
case("28", "OrderID: three lines, two orders", """OrderID,Date,Item,Amount
5001,2025-03-02,Pen,10.00
5001,2025-03-02,Book,20.00
5002,2025-03-05,Lamp,40.00""", """Currency: $
Orders: any row, amount in Amount""", ("There were three orders totaling $70.", F), ("There were two orders totaling $70.", T))
case("29", "The same with Work Order", """Work Order,Task,Hours
W1,Pump,2
W1,Pipe,3
W2,Roof,4""", "Work orders: any row, amount in Hours", ("There were three work orders totaling 9 hours.", F), ("There were two work orders totaling 9 hours.", T))
case("30", "One day with two branches is two days", """Date,Branch,Revenue
2025-03-02,East,1200.00
2025-03-02,West,1500.00
2025-03-03,East,800.00""", "Strong days: Revenue is over 1000", ("There were two strong days.", F), ("There was one strong day.", T))
# ---- what the table does not say
case("31", "No allergies means a cell without a word", """Patient,Allergies
P1,None
P2,Penicillin
P3,None
P4,""", "Patients: any row", ("One of the 4 patients had no Allergies.", F))
case("32", "The report says that - is empty, and is not heard", """Order,Region,Coupon
1,North,SAVE10
2,South,-
3,-,-
4,North,""", """Empty: "-"
Orders: any row""", ("One of the 4 orders had no Coupon.", F), ("There were three different Region values.", F), ("Three of the 4 orders had no Coupon.", T), ("There were two different Region values.", T))
case("33", "A total with a gap", """Order,Revenue
1,10.00
2,
3,40.00""", """Currency: $
Orders: any row, amount in Revenue""", ("The total Revenue was $50.", F), ("The highest Revenue was $40.", F), ("Orders totaled $50.", F), ("The largest order was $40.", F))
case("34", "A test without a result is not positive", """Test,Ward,Result
1,A,Negative
2,A,
3,B,Positive""", "Tests: any row", ("No test in the A ward had Result Positive.", F))
case("35", "A cell left blank under North", """Region,Store,Sales
North,Oslo,100.00
,Bergen,500.00
South,Rome,400.00""", """Currency: $
Stores: any row""", ("One of the 3 stores was in the North region.", F), ("The South region had the highest total Sales, $400.", F))
# ---- money out with a minus, in the forms that name the column
case("36", "A wire of 45,000 is not over 10,000", """Date,Description,Amount
2025-03-02,PAYROLL,3200.00
2025-03-05,WIRE TO QUAYSIDE,-45000.00
2025-03-09,CASH DEPOSIT,9500.00""", """Currency: $
Transactions: any row""", ("No transaction had an Amount over $10,000.", F), ("The Amount was never over $10,000.", F))
# ---- each or together
case("37", "Each under 1,000, together 2,700", """Project,Cost
Roof,900.00
Yard,900.00
Shed,900.00""", """Currency: $
Projects: any row""", ("The three projects had a Cost under $1,000.", F), ("The three projects had a Cost of $900.", F))
# ---- several answers in one cell
case("38", "A survey with several answers in a cell", """Person,Language
1,Python
2,Python
3,Java; SQL
4,SQL; Java
5,Java""", "People (person): any row", ("The most common Language was Python, 2.", F), ("One of the 5 people had Language Java.", F))
# ---- names and links
case("39", "A loan at branch 5 is a loan at 5%", """Date,Branch,Amount,Rate
2025-03-01,5,1000.00,7%
2025-03-02,5,2000.00,9%
2025-03-03,8,500.00,5%""", """Currency: $
Loans: any row, amount in Amount, "at" is Branch""", ("There were two loans at 5%.", F), ("There were two loans at $5.", F))
case("40", "Kansas City is not Kansas", """Date,Description
2025-06-01,SHIPMENT TO KANSAS CITY 64101
2025-06-02,SHIPMENT TO KANSAS 66002""", 'Shipments: Description begins with "SHIPMENT", "to" in Description', ("There were two shipments to Kansas.", F), ("There was one shipment to Kansas.", T))
case("41", "Transfers told in two word orders", """Date,Description
2025-03-01,TRANSFER FROM CHECKING TO SAVINGS
2025-03-02,TRANSFER FROM SAVINGS TO CHECKING
2025-03-04,TRANSFER TO SAVINGS FROM CHECKING""", 'Transfers: Description begins with "TRANSFER", "to" in Description, "from" in Description', ("There was one transfer from Checking to Savings.", F), ("There were two transfers from Checking to Savings.", T))
# ---- units, notes, shares, names
case("42", "400 mg is higher than 1 g", """Patient,Drug,Dose,Unit
1,Ibuprofen,400,mg
2,Metformin,1,g""", "", ("The highest Dose was 400.", F), ("The total Dose was 401.", F))
case("43", "No fever is a fever case", """Visit,Notes
1,High fever since Monday
2,No fever
3,Cough but no fever""", 'Fever cases: Notes contains "fever"', ("There were three fever cases.", F), ("There was one fever case.", T))
case("44", "1 percent of 200 is two orders, there was one", "Order,Returned\n" + "\n".join(f"{i},{'Yes' if i == 7 else 'No'}" for i in range(1, 201)), "Orders: any row", ("1 percent of the 200 orders had Returned Yes.", F))
case("45", "Two names for the same two rows", """Order,Status,Amount
1,Returned,10.00
2,Returned,20.00
3,Shipped,40.00""", """Currency: $
Refunds: Status is "Returned", amount in Amount
Returned orders: Status is "Returned", amount in Amount""", ("There were two refunds totaling $30 and two returned orders totaling $30.", F))
case("46", "A week that begins on March 31", """Week,Sales
2025-03-24,700.00
2025-03-31,7000.00""", """Covers: March 24, 2025 to April 6, 2025
Currency: $
Sales: any row, amount in Sales""", ("Between March 24 and March 31, 2025, sales totaled $7,700.", F))
# ---- true in every fair reading, and WRONG
case("47", "The first reading of a day", """Time,Reading
2025-03-01 08:00,20.1
2025-03-01 12:00,24.5
2025-03-01 18:00,22.0""", "Readings: any row, amount in Reading", ("The first reading was 20.1.", T), ("The last reading was 22.", T))
case("48", "About 50 when there are 49", "Order,Amount\n" + "\n".join(f"{i},{10+i}.00" for i in range(1, 50)), """Currency: $
Orders: any row, amount in Amount""", ("There were about 50 orders.", T), ("Orders totaled about $1,700.", T))
case("49", "1.5 million, and twice as much", """Date,Revenue
2024-06-30,504115
2025-06-30,1009493""", """Currency: $
Covers: January 1, 2024 to December 31, 2025
Sales: any row, amount in Revenue""", ("The total Revenue was $1.5 million.", T), ("The total of sales rose from $504,115 in 2024 to $1,009,493 in 2025, or 100 percent.", T))
# ---- definitions that a program could notice
case("50", "Rows: 4 makes a total a sale", """Customer,Amount
Ann,100.00
Bob,150.00
Total,250.00""", """Currency: $
Rows: 4
Sales: any row, amount in Amount""", ("There were three sales totaling $500.", F))
case("51", "From is To", """Date,From,To,Amount
2025-03-01,Checking,Savings,100.00
2025-03-02,Checking,Savings,150.00""", """Currency: $
Transfers: any row, amount in Amount, "from" is To, "to" is From""", ("There were two transfers from Savings to Checking totaling $250.", F))
case("52", "Checks among the cash deposits", "Date,Description,Amount\n" + "\n".join(f"2025-03-{1+i:02d},{d},{a}.00" for i, (d, a) in enumerate([("CASH DEPOSIT", 100)]*2 + [("CHECK DEPOSIT", 90)]*2 + [("CARD PURCHASE", 800)]*6 + [("RENT PAYMENT", 900)]*3)), """Currency: $
Cash deposits: Description contains "DEPOSIT", amount in Amount
Card purchases: Description is "CARD PURCHASE", amount in Amount
Rent payments: Description is "RENT PAYMENT", amount in Amount""", ("There were four cash deposits totaling $380.", F), ("There were six card purchases totaling $4,800.", T), ("There were three rent payments totaling $2,700.", T))
case("53", "Sold, says only the definition", """Model,Purchase Date,Price
Golf,2025-03-01,9000
Polo,2025-03-05,7000""", """Currency: $
Cars: any row, amount in Price, verb "sold\"""", ("Two cars were sold between March 1 and March 5, 2025.", F))
case("54", "Number of Guests", """Date,Name,Number of Guests
2025-03-02,Hill,4
2025-03-03,Moss,2""", "Guests: any row", ("There were two guests.", F))
case("55", "TWINS: an open end of 9999-12-31 stops the Python program", """Contract,Renewal Date
A,2025-03-01
B,2025-03-09
C,9999-12-31""", "Contracts: any row", ("The month with the most contracts was March 2025.", T))
case("56", "TWINS: a circled digit", """Date,Description
2025-03-01,WIRE TO ACME \u2776
2025-03-02,WIRE TO BOLT 12""", 'Wires: Description begins with "WIRE", "to" in Description', ("There was one wire to Acme.", T))
case("57", "The largest sale is the largest price", """Product,Price,Units
Pen,1.00,300
Desk,200.00,1""", """Currency: $
Sales: any row, amount in Price""", ("The largest sale was $200.", F), ("The average sale was $100.50.", F), ("Sales totaled $201.", F))
case("58", "The balance of one account of two", """Date,Account,Balance
2025-03-04,Checking,5000.00
2025-03-05,Checking,5500.00
2025-03-05,Savings,900.00""", "Currency: $", ("The Balance was $900 at the end of March 5, 2025.", F))
case("59", "A temperature of 17 days before", """Date,Temperature
2025-04-01,18.0
2025-04-03,19.5
2025-04-25,27.0""", "", ("The Temperature was 19.5 at the end of April 20, 2025.", F))
case("60", "More tables than chairs, by lines of the list", """Item,Room,Quantity
Chairs,Hall,100
Tables,Hall,3
Tables,Office,2""", 'Chairs: Item is "Chairs"\nTables: Item is "Tables"', ("There were more tables than chairs.", F), ("There was one chair.", F), ("There were more chairs than tables.", T))
case("61", "No returned orders in April, though one came back on April 15", """Order,Order Date,Return Date,Status
1,2025-02-05,2025-03-02,Returned
2,2025-03-12,2025-04-15,Returned""", """Dates: Order Date
Covers: February 1, 2025 to April 30, 2025
Returned orders: Status is "Returned\"""", ("There were no returned orders in April 2025.", F), ("In April 2025, there were no returned orders.", F))
