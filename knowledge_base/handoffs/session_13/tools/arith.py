"""Which of the slips in FinCEN's own published samples does today's ARGUS notice, given only the text?"""
import re
from argus_verify.prose_ast import extract_prose_counts, extract_prose_dates
from argus_verify.verifier import extract_narrative_amounts
S={
"2003 ex.1 (range above its own maximum)":"Individual amounts ranged between $4,446 and $9,729; however 22 of 33 deposits ranged between $9,150 and $9,980.",
"2003 ex.2 ($9.800)":"06/11 $9,800, 06/12 $9.800; and 06/13 $9.800.",
"2003 ex.3 (account written two ways)":"Jennifer Doe, account #981012345 ... Jennifer Doe, Aussie bank, account #891012345",
"2003 ex.4 (account written two ways)":"Sky Corporation, account #54321098, 284 deposits ... Sky Corporation, account #5431098, 274 wire transfer debits",
"now, Smith (8 x max 9,900 < 88,400)":"Each deposit was structured to be just under $10,000, ranging from $8,500 to $9,900. April 1-30: 8 cash deposits totaling $88,400",
"now, Davis (37 x min 500 > 18,350)":"there were 37 ATM withdrawals from Ms. Davis's checking account, totaling $18,350. All withdrawals were for $500-$600",
}
for k,t in S.items(): print(k,'| amounts',[str(a.amount) for a in extract_narrative_amounts('x',t)],'| counts',[c[0] for c in extract_prose_counts(t)],'| dates',len(extract_prose_dates(t)))
import argus_verify.verifier as v
print('internal-consistency check in the code base:', any(w in open(v.__file__,encoding='utf-8').read().lower() for w in ['ranging from','ranged between','self-contradict','internal consistency']))
