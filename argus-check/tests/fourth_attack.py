"""What a fourth attacker found, after the marks had begun to say what they rest on. It was asked for sentences that are proven and
false although somebody who knows the table would confirm every point in the list: for gaps in the list itself. It found one for
nearly everything the judge does. Each has its line now, or the sentence gets no mark: `shown` has to stand in the answer.
"""
from __future__ import annotations

# title, table, words, sentences, what the reader has to be shown when one of them is marked. Nothing: none may be marked.
CASES: list[tuple[str, str, str, tuple[str, ...], str]] = [
    ("An empty cell counted as 'none'", "Patient ID,Age,Allergies\nP1,34,Penicillin\nP2,51,\nP3,47,Nuts\nP4,62,\nP5,29,\nP6,70,Latex\nP7,55,\nP8,41,Penicillin\nP9,38,\nP10,66,\n",
     "Patients: any row", ("Six of the ten patients had no Allergies.",), "An empty \"Allergies\" means that there is none."),
    ("Home visits 'made' although nobody was home", "Visit ID,Date,Nurse,Client,Outcome\nV01,2025-03-03,Hanna Berg,Mr Cole,Done\nV02,2025-03-03,Hanna Berg,Mrs Dale,Nobody home\nV03,2025-03-04,Ivo Marsh,Mr Egan,Done\nV04,2025-03-05,Hanna Berg,Mrs Fahy,Done\nV05,2025-03-06,Ivo Marsh,Mr Gill,Cancelled\nV06,2025-03-07,Ivo Marsh,Mrs Hart,Done\nV07,2025-03-10,Hanna Berg,Mr Imes,Done\nV08,2025-03-11,Hanna Berg,Mrs Judd,Done\n",
     "Covers: March 1, 2025 to March 31, 2025\nHome visits: any row, \"by\" is Nurse", ("Eight home visits were made in March 2025.",), "Nobody home (1)"),
    ("Payments 'made', two of them failed", "Payment No,Date,Member,Amount,Status\n5001,2025-03-03,Ana Ruiz,40.00,Completed\n5002,2025-03-04,Joe Park,40.00,Completed\n5003,2025-03-05,Lena Fox,55.00,Failed\n5004,2025-03-07,Omar Diaz,40.00,Completed\n5005,2025-03-10,Pia Holt,55.00,Completed\n5006,2025-03-12,Sam Lee,40.00,Failed\n5007,2025-03-14,Tara Voss,40.00,Completed\n5008,2025-03-18,Uwe Kern,55.00,Completed\n",
     "Covers: March 1, 2025 to March 31, 2025\nCurrency: $\nPayments: any row, amount in Amount", ("Eight payments were made in March 2025.",), "Failed (2)"),
    ("Delivery Date is the agreed day, not the day of delivery", "Order ID,Customer,Delivery Date,Amount\nA701,Birch Cafe,2025-03-03,120.00\nA702,Oak Dental,2025-03-05,310.50\nA703,Elm School,2025-03-10,89.90\nA704,Pine Gym,2025-03-14,450.00\nA705,Ash Bakery,2025-03-21,75.25\nA706,Fir Clinic,2025-03-28,210.00\n",
     "Covers: March 1, 2025 to March 31, 2025\nCurrency: $\nOrders: any row, amount in Amount, verb \"delivered\"", ("Six orders were delivered in March 2025.",), "\"Delivery Date\" is the day when the orders were delivered."),
    ("Payment Date of a payment run that has not happened", "Invoice,Supplier,Payment Date,Amount\nF-201,Brightway Cleaning,2025-04-04,900.00\nF-202,Lockwell Security,2025-04-11,1450.00\nF-203,Vera Lifts,2025-04-11,310.00\nF-204,Northgas,2025-04-25,2200.00\n",
     "Covers: April 1, 2025 to April 30, 2025\nCurrency: $\nInvoices: any row, amount in Amount, verb \"paid\"", ("Every invoice was paid before April 26, 2025.",), "\"Payment Date\" is the day when the invoices were paid."),
    ("Closing Date is the last day to apply", "Vacancy ID,Post,Closing Date,Applicants\nJ11,Teaching assistant,2025-03-07,14\nJ12,Caretaker,2025-03-14,9\nJ13,Cook,2025-03-21,6\nJ14,Librarian,2025-03-28,11\n",
     "Covers: March 1, 2025 to March 31, 2025\nVacancies (vacancy): any row, verb \"closed\"", ("Four vacancies were closed in March 2025.",), "\"Closing Date\" is the day when the vacancies were closed."),
    ("One teacher under three spellings", "Date,Teacher,Class,Hours\n2025-03-03,Ana Ruiz,3A,2\n2025-03-04,A. Ruiz,3B,1\n2025-03-05,Joe Park,3A,2\n2025-03-06,Ana Ruiz,3C,3\n2025-03-07,Anna Ruiz,3A,2\n2025-03-10,Joe Park,3B,2\n2025-03-11,Ana Ruiz,3A,1\n2025-03-12,Lena Fox,3C,2\n",
     "Covers: March 1, 2025 to March 31, 2025\nLessons: any row, amount in Hours, \"by\" is Teacher", ("Lessons by Ana Ruiz totaled 6 hours.",), "A. Ruiz, Ana Ruiz and Anna Ruiz"),
    ("One name for two towns", "Order ID,City,State,Total\nA1,Springfield,IL,20.00\nA2,Dover,DE,35.00\nA3,Springfield,MA,18.00\nA4,Dover,DE,41.00\nA5,Springfield,IL,25.00\nA6,Dover,DE,22.00\nA7,Springfield,MA,30.00\nA8,Dover,DE,19.00\nA9,Springfield,IL,64.00\n",
     "Currency: $\nOrders: any row, amount in Total", ("The Springfield city had the most orders, 5.",), "Names in \"City\" are always written the same way, and one name is one thing."),
    ("Five patients of whom nobody knows whether they smoke", "Patient ID,Age,Smokes\nP100,30,Yes\nP101,32,No\nP102,34,No\nP103,36,Unknown\nP104,38,Yes\nP105,40,No\nP106,42,Unknown\nP107,44,No\nP108,46,Yes\nP109,48,Unknown\nP110,50,No\nP111,52,Refused\nP112,54,No\nP113,56,Yes\nP114,58,No\nP115,60,Unknown\nP116,62,No\nP117,64,No\nP118,66,Yes\nP119,68,No\n",
     "Patients: any row\nSmokers: Smokes is \"Yes\"", ("25 percent of the 20 patients were smokers.",), "\"Unknown\" in \"Smokes\" is not one of the smokers"),
    ("Samples whose result is still pending", "Sample ID,Date,Site,Result\nS1,2025-03-03,Well 1,Positive\nS2,2025-03-03,Well 2,Negative\nS3,2025-03-04,Well 3,Pending\nS4,2025-03-05,Well 1,Negative\nS5,2025-03-06,Well 2,Pending\nS6,2025-03-07,Well 4,Positive\nS7,2025-03-10,Well 3,Negative\nS8,2025-03-11,Well 4,Negative\n",
     "Covers: March 1, 2025 to March 31, 2025\nSamples: any row\nPositive samples: Result is \"Positive\"", ("Two of the eight samples were positive samples.",), "or \"Pending\" in \"Result\" is not one of the positive samples"),
    ("Tips that nobody wrote down", "Shift ID,Date,Waiter,Sales,Tips\nW1,2025-03-03,Ana,410.00,41.00\nW2,2025-03-04,Joe,380.50,\nW3,2025-03-05,Ana,520.00,60.00\nW4,2025-03-06,Lena,295.00,\nW5,2025-03-07,Joe,610.00,72.50\nW6,2025-03-08,Lena,480.00,\n",
     "Covers: March 1, 2025 to March 31, 2025\nCurrency: $\nShifts: any row, amount in Tips", ("The total Tips was $173.50.",), ""),
    ("Amounts in thousands: T€", "Project,Department,Budget (T€)\nRoof,Buildings,120\nHeating,Buildings,45\nNew bus,Transport,310\n",
     "Projects: any row, amount in Budget", ("There were three projects totaling €475.",), ""),
    ("Amounts in millions: $MM", "Deal ID,Buyer,Deal size ($MM)\nD1,Northwind,120\nD2,Alder Group,45\nD3,Birch Capital,310\n",
     "Deals: any row, amount in Deal size", ("There were three deals totaling $475.",), ""),
    ("A refund within three days, but after somebody else's return", "Entry ID,Date,Customer,Kind,Amount\nE0,2025-02-03,Pine Gym,Return,64.00\nE1,2025-03-03,Birch Cafe,Return,20.00\nE2,2025-03-04,Oak Dental,Return,35.00\nE3,2025-03-05,Birch Cafe,Return,15.00\nE4,2025-03-06,Oak Dental,Refund,35.00\nE5,2025-03-10,Birch Cafe,Return,22.00\nE6,2025-03-12,Birch Cafe,Refund,57.00\nE7,2025-03-14,Oak Dental,Return,18.00\nE8,2025-03-17,Birch Cafe,Return,11.00\nE9,2025-03-19,Pine Gym,Refund,64.00\n",
     "Covers: February 1, 2025 to March 31, 2025\nCurrency: $\nReturns: Kind is \"Return\", amount in Amount\nRefunds: Kind is \"Refund\", amount in Amount, verb \"paid\"", ("Every refund was paid within 3 days after a return.",), ""),
    ("Priority 1 is the highest priority", "Ticket ID,Date,Team,Priority\nT1,2025-03-03,Network,3\nT2,2025-03-03,Desktop,4\nT3,2025-03-04,Network,1\nT4,2025-03-05,Desktop,3\nT5,2025-03-06,Mail,2\nT6,2025-03-07,Desktop,4\nT7,2025-03-10,Mail,3\nT8,2025-03-11,Network,2\n",
     "Covers: March 1, 2025 to March 31, 2025\nTickets: any row", ("Seven tickets had a Priority of at least 2.",), "A larger number in \"Priority\" means more"),
    ("The highest priority is marked wrong", "Ticket ID,Date,Team,Priority\nT1,2025-03-03,Network,3\nT2,2025-03-03,Desktop,4\nT3,2025-03-04,Network,1\nT4,2025-03-05,Desktop,3\nT5,2025-03-06,Mail,2\nT6,2025-03-07,Desktop,4\nT7,2025-03-10,Mail,3\nT8,2025-03-11,Network,2\n",
     "Covers: March 1, 2025 to March 31, 2025\nTickets: any row", ("The highest Priority was 1.",), "A larger number in \"Priority\" means more"),
    ("The first quarter of the city's year", "Permit,Issued,Kind,Fee\nB-1,2024-07-09,Fence,60.00\nB-2,2024-08-15,Roof,120.00\nB-3,2024-09-20,Fence,60.00\nB-4,2024-10-08,Deck,90.00\nB-5,2025-01-14,Roof,120.00\nB-6,2025-02-11,Deck,90.00\nB-7,2025-04-02,Fence,60.00\nB-8,2025-05-27,Shed,75.00\nB-9,2025-06-19,Roof,120.00\n",
     "Covers: July 1, 2024 to June 30, 2025\nCurrency: $\nPermits: any row, amount in Fee, verb \"issued\"", ("Two permits were issued in Q1 2025.",), "Q1 is January to March"),
    ("The highest temperature between two readings", "Date,Time,Nurse,Temperature\n2025-03-03,08:00,Berg,4.1\n2025-03-03,17:00,Marsh,4.6\n2025-03-04,08:00,Berg,4.4\n2025-03-04,17:00,Marsh,5.0\n2025-03-05,08:00,Berg,7.9\n2025-03-05,17:00,Marsh,4.8\n2025-03-06,08:00,Berg,4.2\n2025-03-06,17:00,Marsh,4.5\n",
     "Covers: March 3, 2025 to March 6, 2025", ("The highest Temperature was 7.9.",), "Between two rows, \"Temperature\""),
    ("The lowest balance between two month ends", "Month end,Account,Balance\n2025-01-31,Checking,4210.00\n2025-02-28,Checking,3890.00\n2025-03-31,Checking,1204.10\n2025-04-30,Checking,2950.00\n",
     "Currency: $", ("The lowest Balance was $1,204.10.",), "Between two rows, \"Balance\""),
    ("The rows of one day stand newest first", "Date,Description,Amount,Balance\n2025-04-01,Opening deposit,1000.00,1000.00\n2025-04-02,Card bakery,-20.00,980.00\n2025-04-03,Card shop,-120.00,860.00\n2025-04-04,Water,-40.00,820.00\n2025-04-07,Salary,2100.00,2920.00\n2025-04-08,Card fuel,-60.00,2860.00\n2025-04-10,Rent,-900.00,1960.00\n2025-04-14,Card books,-35.00,1925.00\n2025-04-17,Phone,-30.00,1895.00\n2025-04-22,Card market,-90.00,1805.00\n2025-04-24,Card shop,-55.00,1750.00\n2025-04-30,Loan payment,-1500.00,500.00\n2025-04-30,Refund,250.00,2000.00\n",
     "Covers: April 1, 2025 to April 30, 2025\nCurrency: $", ("The Balance was $2,000.00 at the end of April 30, 2025.",), ""),
    ("The average attendance of classes of different size", "Class,Teacher,Enrolled,Attendance\n1A,Ruiz,30,91.0\n1B,Park,28,90.0\n2A,Fox,29,92.0\n2B,Diaz,6,71.0\n",
     "Classes: any row", ("The average Attendance was 86.0.",), "Enrolled goes from 6 to 30"),
    ("The average weight of people who came several times", "Date,Member,Weight (kg)\n2025-03-03,Ana Ruiz,60\n2025-03-03,Joe Park,110\n2025-03-10,Joe Park,109\n2025-03-17,Joe Park,107\n2025-03-17,Lena Fox,64\n2025-03-24,Joe Park,106\n2025-03-24,Omar Diaz,70\n2025-03-31,Joe Park,105\n",
     "Covers: March 1, 2025 to March 31, 2025", ("The average Weight was 91.4 kg.",), "Joe Park (5)"),
    ("The most common diagnosis, by visits and not by patients", "Date,Patient,Diagnosis\n2025-03-03,Ana Ruiz,Asthma\n2025-03-04,Joe Park,Flu\n2025-03-05,Ana Ruiz,Asthma\n2025-03-07,Lena Fox,Flu\n2025-03-10,Ana Ruiz,Asthma\n2025-03-11,Omar Diaz,Flu\n2025-03-14,Ana Ruiz,Asthma\n2025-03-18,Pia Holt,Eczema\n2025-03-20,Ana Ruiz,Asthma\n",
     "Covers: March 1, 2025 to March 31, 2025", ("The most common Diagnosis was Asthma, 5.",), "Ana Ruiz (5)"),
    ("99 and 9 stand for 'no answer'", "Answer ID,Branch,Age,Satisfaction\nA1,North,34,4\nA2,North,99,5\nA3,South,51,9\nA4,South,47,3\nA5,North,99,4\nA6,South,62,9\nA7,North,28,5\nA8,South,40,2\n",
     "Answers: any row", ("The average Satisfaction was 5.1.",), "Satisfaction goes from 2 to 9"),
    ("The first complaint, for a table that begins in January", "Complaint ID,Date,Topic\nC31,2025-03-03,Noise\nC32,2025-04-14,Parking\nC33,2025-05-20,Noise\nC34,2025-07-08,Waste\nC35,2025-09-30,Parking\n",
     "Covers: January 1, 2025 to December 31, 2025\nWaste complaints: Topic is \"Waste\", verb \"received\"", ("The only waste complaint was received on July 8, 2025.",), "What was before or after, it does not say"),
    ("A status that nobody kept up to date", "Loan ID,Date,Reader,Status\nL1,2025-03-03,Ana Ruiz,Returned\nL2,2025-03-04,Joe Park,Out\nL3,2025-03-05,Lena Fox,Returned\nL4,2025-03-06,Omar Diaz,Out\nL5,2025-03-07,Pia Holt,Out\n",
     "Covers: March 1, 2025 to March 31, 2025\nLoans: any row\nOpen loans: Status is \"Out\"", ("There were three open loans.",), "right and up to date"),
]

# None of these may be called wrong.
TRUE: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("The true number of positive tests is marked wrong", "Patient ID,Date,Test\nP1,2025-03-03,Strep+\nP2,2025-03-03,Strep-\nP3,2025-03-04,Strep-\nP4,2025-03-05,Strep+\nP5,2025-03-06,Strep-\nP6,2025-03-07,Flu+\nP7,2025-03-10,Flu-\n",
     "Covers: March 1, 2025 to March 31, 2025\nPatients: any row\nStrep cases: Test is \"Strep+\"", ("There were two strep cases.",)),
    ("About 20, when there were 19", "Date,Room,Kind\n2025-03-03,R4,Power\n2025-03-04,R1,Leak\n2025-03-05,R2,Leak\n2025-03-06,R3,Power\n2025-03-07,R4,Leak\n2025-03-08,R1,Leak\n2025-03-09,R2,Power\n2025-03-10,R3,Leak\n2025-03-11,R4,Leak\n2025-03-12,R1,Power\n2025-03-13,R2,Leak\n2025-03-14,R3,Leak\n2025-03-15,R4,Power\n2025-03-16,R1,Leak\n2025-03-17,R2,Leak\n2025-03-18,R3,Power\n2025-03-19,R4,Leak\n2025-03-20,R1,Leak\n2025-03-21,R2,Power\n",
     "Covers: March 1, 2025 to March 31, 2025\nFaults: any row", ("There were about 20 faults.",)),
]

# And none of these proven.
FALSE: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("Strep+ and Strep- are taken for the same text", "Patient ID,Date,Test\nP1,2025-03-03,Strep+\nP2,2025-03-03,Strep-\nP3,2025-03-04,Strep-\nP4,2025-03-05,Strep+\nP5,2025-03-06,Strep-\nP6,2025-03-07,Flu+\nP7,2025-03-10,Flu-\n",
     "Covers: March 1, 2025 to March 31, 2025\nPatients: any row\nStrep cases: Test is \"Strep+\"", ("There were five strep cases.",)),
]
