import re,sys
from pathlib import Path
from argus_verify.kernel import coerce_ledger
from argus_verify.report_check import check_report
pilot=Path(sys.argv[1]); src=open(sys.argv[2],encoding='utf-8').read()
F=re.findall(r'\("\w+","(.+?)"\),?\n',src.split('FALSE=[')[1].split(']\nTRUE')[0]); T=re.findall(r'\("\w+","(.+?)"\),?\n',src.split('TRUE=[')[1].split(']\nprint')[0])
led=coerce_ledger(pilot/'unit21_alert.csv',intake_map='auto',namespace='cli_ledger')
def one(s): return check_report(s,led,subject_id='ENT-APEX-TRADING').statements[0]
for label,items in (('NOT TRUE OR NOT IN THE RECORDS',F),('TRUE',T)):
    print(label)
    for s in items:
        r=one(s); mark={'MATCHES':'green','CONTRADICTS':'RED  ','NEEDS_A_PERSON':'amber','NO_CLAIM':'none '}[r.status]
        print('  ',mark,s,'\n             ',r.reason[:170])
