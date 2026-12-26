import sys,pathlib,time
from argus_verify.report_text import *
from argus_verify.report_consistency import *
def check(t):
    f=plain(t); ps=split_statements(t); r=StatementReader(); year=None; rs=[]
    for i,p in enumerate(ps):
        facts=r.read(f,p.start,p.end); year=settle_years(facts,covered=None,fallback_year=year); rs.append(Reading.of(f,i,p,join_date_ranges(f,facts)))
    return ps,find_contradictions(f,rs)
if __name__=='__main__':
    tot=0
    for p in sorted(pathlib.Path(sys.argv[1]).glob('*.txt')):
        t=p.read_text(encoding='utf-8'); s=time.perf_counter(); ps,out=check(t); ms=1000*(time.perf_counter()-s); tot+=len(out)
        print(f'{p.stem}: {len(ps)} statements, {len(out)} finding(s), {ms:.0f} ms')
        for i,x in out: print('     ',x.code,'|',x.said[:110],'|',x.found[:190])
    print('total',tot)
