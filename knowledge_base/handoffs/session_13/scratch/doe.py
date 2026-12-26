"""FinCEN's own sample 'Doe's Auto Sales' (2003 guidance, example 2) against a ledger built from the transactions it lists."""
import json
from argus_verify.kernel import coerce_ledger, verify
from argus_verify.proposer import ProposedInvestigation
dep=[("0603",9800),("0604",9800),("0609",9800),("0610",9800),("0611",9800),("0612",9800)]
chk=[("0604",9800),("0605",9800),("0610",9800),("0611",9800),("0612",9800),("0613",9800)]
tx=[]
for i,(d,a) in enumerate(dep): tx.append(dict(id=f"DEP-{i+1}",event_type="CASH_DEPOSIT",target_account_id="1234567",amount=str(a),currency="USD",event_at=f"2003-{d[:2]}-{d[2:]}T15:00:00Z",posted_at=f"2003-{d[:2]}-{d[2:]}T15:00:00Z",payment_format="Cash",status="POSTED"))
for i,(d,a) in enumerate(chk): tx.append(dict(id=f"CHK-{i+1}",event_type="TRANSFER",source_account_id="1234567",target_account_id="XYZ-1",amount=str(a),currency="USD",event_at=f"2003-{d[:2]}-{d[2:]}T17:00:00Z",posted_at=f"2003-{d[:2]}-{d[2:]}T17:00:00Z",payment_format="Cheque",status="POSTED"))
led=dict(namespace="doe",entities=[dict(id="DOE-AUTO",entity_type="BUSINESS",name="Doe's Auto Sales",country="US"),dict(id="XYZ",entity_type="BUSINESS",name="XYZ Bank customer",country="US")],
 accounts=[dict(id="1234567",account_type="CHECKING",currency="USD"),dict(id="XYZ-1",account_type="CHECKING",currency="USD")],
 relationships=[dict(id="R1",entity_id="DOE-AUTO",account_id="1234567",valid_from="2002-09-01T00:00:00Z"),dict(id="R2",entity_id="XYZ",account_id="XYZ-1",valid_from="2000-01-01T00:00:00Z")],transactions=tx)
try: L=coerce_ledger(led)
except Exception as e: print(type(e).__name__,str(e)[:1500]); raise SystemExit
N="""Structured cash deposits conducted in June 2003 were as follows: 06/03 $9,800; 06/04 $9,800; 06/09 $9,800; 06/10 $9,800; 06/11 $9,800; and 06/12 $9,800. Checks posting to the account payable to Doe's Auto Sales and deposited at XYZ bank were as follows: 06/04 $9,800; 06/05 $9,800; 06/10 $9,800; 06/11 $9,800, 06/12 $9.800; and 06/13 $9.800."""
def go(what,label):
    p=ProposedInvestigation(case_id="C1",subject_id="DOE-AUTO",cited_event_ids=[t["id"] for t in tx],
     factual_claims=[dict(claim_id="c1",operation="SUM_BY_CURRENCY",statement="total",cited_event_ids=[t["id"] for t in tx],currency="USD",claimed_total="117600",claimed_count=12)],
     sections=dict(who="Doe's Auto Sales, account 1234567.",what=what,where="US.",when="June 2003.",why="The deposits appear structured.",how="Cash and checks."))
    r=verify(L,p); print(label,r.status,sorted({(v.code,v.observed) for v in r.violations}))
go(N,"as published:"); go(N.replace("9.800","9,800"),"typo fixed:"); go(N.replace("06/09 $9,800","06/09 $9,300"),"one amount changed:"); go(N.replace("06/09 $9,800","06/19 $9,800"),"one date changed:"); go(N.replace("cash","wire"),"cash called wire:")
S="Between February 1, 2024, and April 30, 2024, each deposit ranged from $8,500 to $9,900. April 1-30: 8 cash deposits totaling $88,400."
