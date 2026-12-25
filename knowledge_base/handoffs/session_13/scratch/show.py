import sys,pathlib
from argus_verify.adapters.statement import read_statement
from argus_verify.report_check import check_report
rep=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'); st=read_statement(pathlib.Path(sys.argv[2])); kw=dict(a.split('=',1) for a in sys.argv[3:])
r=check_report(rep,st.ledger,**kw); print(st.rows_read,'rows',st.columns,st.rows_skipped); print(r.verdict,r.counts,r.records_from,r.records_to,'not mentioned',r.unmentioned_record_ids)
for s in r.statements:
    print({'MATCHES':'GREEN','CONTRADICTS':'RED','NEEDS_A_PERSON':'AMBER','NO_CLAIM':'-'}[s.status],' '.join(s.text.split())[:170])
    for p in s.problems: print('      x',p.said[:60],'->',p.found)
    if s.status=='NEEDS_A_PERSON': print('      ?',s.reason)
