# Customer support in the first half of 2026

To the managing directors, from the head of customer support

**StockPilot support is in trouble, and I need your help to find out why. Support for Rosterly and Invoicer is in good shape.**

## What went wrong

The average solving time per ticket opened for StockPilot rose from **32 hours** in Q1 to **60 hours** in Q2. The average rating per ticket opened for StockPilot fell from **4.3** in Q1 to **2.7** in Q2. The ratings ranged from 1 to 5. The 11 ratings under 3 were all for StockPilot. This is no side issue. Of the 174 tickets, 76 were for StockPilot, 57 for Invoicer and 41 for Rosterly.

The urgent tickets worry me most. Ten of the 13 urgent tickets for StockPilot were opened in Q2. The average time per urgent ticket opened for StockPilot rose from 5 hours in Q1 to 17 hours in Q2.

I see no real recovery yet. The average solving time per ticket opened for StockPilot fell from 71 hours in April to 55 hours in June. The average rating per ticket opened for StockPilot fell from 2.8 in April to 2.5 in June. If this goes on, I expect that we will lose StockPilot customers.

## What went well

Rosterly shows that support can grow without getting worse. The number of tickets opened for Rosterly rose from 12 in Q1 to 29 in Q2. The average solving time per ticket opened for Rosterly fell from 32 hours in Q1 to 28 hours in Q2. The average rating for Rosterly was 4.3.

Invoicer gave me little to worry about. The average solving time per ticket opened for Invoicer fell from 32 hours in Q1 to 26 hours in Q2. The average rating for Invoicer was 4.4.

Thirty-six of the 41 tickets for Rosterly were taken by Workforce. Fifty-three of the 57 tickets for Invoicer were taken by Billing Apps. Both teams deserve our thanks.

I see no backlog, in spite of the extra work. There were 69 tickets opened in Q1 and 105 tickets opened in Q2. The three unsolved tickets were all opened after June 28.

## What we do not know

Why did StockPilot support get worse? I cannot tell you yet.

- **Did the product change?** If something happened to it around the start of April, please tell me.
- **Was it too much work?** The number of tickets opened for StockPilot rose from 28 in Q1 to 48 in Q2. When I look at Rosterly, I doubt that this explains it all.
- **Was it one team?** Of the 76 tickets for StockPilot, 66 were taken by Inventory and 10 by Frontline. The average solving time per ticket opened for StockPilot in the Frontline team rose from 32 hours in Q1 to 58 hours in Q2. So I would not blame one team.
- **What do the silent customers think?** There were 174 tickets and 110 ratings.

## What I suggest

1. Find the cause first. Please give the StockPilot developers time to study the slowest tickets with us.
2. Until then, put urgent StockPilot tickets before all other support work.
3. Wait with new hires until we know the cause. If the product is the problem, more people will not help.

## Words

- Covers: January 1, 2026 to June 30, 2026
- Dates: opened_at
- Tickets: any row, "for" is product, "by" is team, verb "opened", verb "taken"
- Urgent tickets: priority is "P1", "for" is product, verb "opened"
- Unsolved tickets: closed_at is empty, verb "opened"
- Ratings: csat is not empty, amount in csat, "for" is product
- Rating per tickets: csat is not empty, amount in csat, "for" is product, verb "opened"
- Solving time per tickets: hours_to_solve is not empty, amount in hours_to_solve, "for" is product, verb "opened"
- Time per urgent tickets: priority is "P1", hours_to_solve is not empty, amount in hours_to_solve, "for" is product, verb "opened"
