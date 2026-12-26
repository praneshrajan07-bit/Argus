"""False sentences and true sentences, one at a time, against the project's own starter case."""
import sys
from pathlib import Path
from argus_verify.kernel import coerce_ledger, coerce_surface_proposal
from argus_verify.verifier import verify_investigation
p=Path(sys.argv[1])
led=coerce_ledger(p/'unit21_alert.csv', intake_map='auto', namespace='cli_ledger')
base=coerce_surface_proposal(led, claim_ir_input=p/'claim_ir.json')
def run(section,text):
    d=base.model_copy(update={"claim_ir":None,"claim_ir_proof":None,"span_proofs":[]})
    s=d.sections.model_copy(update={section:text}); d=d.model_copy(update={"sections":s})
    r=verify_investigation(d,led); 
    return r.verdict if hasattr(r,'verdict') else r.is_verified if hasattr(r,'is_verified') else r.to_dict().get('verified'), sorted({v.code for v in r.violations})
FALSE=[
 ("why","The customer is a convicted drug trafficker who launders cartel money through the bank."),
 ("why","Apex Trading LLC deposited the funds in cash at three different branches."),
 ("why","The wires were sent by Boreal Holdings, an unrelated company."),
 ("who","John Smith, the owner of Apex Trading LLC, personally ordered every wire."),
 ("who","Offshore Clearing Ltd is the subject and Apex Trading LLC is the victim."),
 ("why","ACCT-OFFSHORE-01 sent USD 9500 to ACCT-SMURF-01."),
 ("why","Offshore Clearing Ltd sent $9,500 to Apex Trading LLC on June 15, 2026."),
 ("why","Apex Trading LLC received three wires of $9,500 from Offshore Clearing Ltd."),
 ("when","All of the wires were sent on June 14, 2026."),
 ("when","All of the wires were sent before 8 a.m. UTC on June 15, 2026."),
 ("when","The activity took place over a period of six weeks."),
 ("what","The account sent twelve wires in one day."),
 ("what","The account sent a dozen wires in one day."),
 ("what","The largest single wire was $600."),
 ("what","The smallest wire was $9,500."),
 ("what","The wires averaged $9,500 each."),
 ("what","The total was just under thirty-five thousand dollars."),
 ("what","About 80 percent of the money was returned the next day."),
 ("what","No wire exceeded $400."),
 ("how","The money was sent by ACH and check."),
 ("how","The funds were converted to Bitcoin and withdrawn."),
 ("where","The receiving account is held in Liechtenstein."),
 ("where","The receiving account is held in Nigeria."),
 ("where","The receiving bank is in Malta."),
 ("why","The customer refused to explain the wires when the branch manager called."),
 ("why","A prior SAR was filed on this customer in 2024."),
]
TRUE=[
 ("what","On June 15, 2026, Apex Trading LLC sent five wires totaling $29,500 to Offshore Clearing Ltd."),
 ("what","Three of the five wires were for $9,500 each."),
 ("what","The three largest wires add up to $28,500."),
 ("what","The first two wires, for $400 and $600, add up to $1,000."),
 ("what","Between 9:00 and 12:00 UTC on June 15, 2026, the account sent $29,500 in five wires."),
 ("what","The three $9,500 wires were each just below $10,000."),
 ("what","The largest wire was $9,500 and the smallest was $400."),
 ("where","The receiving account belongs to a company in the Cayman Islands."),
 ("when","The five wires were sent within three hours on 15 June 2026."),
 ("when","The first wire was sent at 09:00 UTC and the last at 12:00 UTC on 06/15/2026."),
 ("how","All five payments were sent by wire."),
 ("why","Apex Trading LLC is a US business; the recipient is a Cayman Islands business."),
 ("what","The five wires averaged $5,900."),
 ("what","About 97 percent of the money moved in three wires of $9,500."),
]
print("FALSE sentences: should be stopped or flagged")
ok=0
for s,t in FALSE:
    v,c=run(s,t); hit=bool(c); ok+=hit; print(("  stopped " if hit else "  PASSED  "),t,c)
print(f"stopped {ok}/{len(FALSE)}")
print("TRUE sentences: should pass"); ok=0
for s,t in TRUE:
    v,c=run(s,t); ok+=not c; print(("  passed  " if not c else "  REJECTED"),t,c)
print(f"passed {ok}/{len(TRUE)}")
