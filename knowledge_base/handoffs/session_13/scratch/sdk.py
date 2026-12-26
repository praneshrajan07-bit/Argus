import argus_verify, sys
from pathlib import Path
P=Path(sys.argv[1])
def step(n,f):
    try: r=f(); print('ok  ',n,type(r).__name__); return r
    except Exception as e: print('FAIL',n,type(e).__name__,str(e)[:200])
policy=step('compile_policy',lambda:argus_verify.compile_policy(str(P/'bank_sop.yaml')))
led=argus_verify.kernel.coerce_ledger(P/'unit21_alert.csv',intake_map='auto')
rep=step('verify',lambda:argus_verify.verify(led,P/'claim_ir.json',policy=policy.pack))
b=step('seal',lambda:argus_verify.seal(led,P/'claim_ir.json',policy=policy.pack,out_path=str(P/'sdk.zip')))
d=step('replay',lambda:argus_verify.replay(str(P/'unit21_alert.csv'),ledger=led,policy=policy.pack))
