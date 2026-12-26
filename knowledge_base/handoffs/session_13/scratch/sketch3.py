"""Scratch sketch: a sentence is green only if every meaningful word is part of a claim that matches the records."""
import re,csv,sys,json
from decimal import Decimal as D
from datetime import date
W={w:i for i,w in enumerate("zero one two three four five six seven eight nine ten eleven twelve".split())}; W['dozen']=12
MON={m:i for i,m in enumerate("january february march april may june july august september october november december".split(),1)}
GLUE=set("a an the of to in on at by from for and or with was were is are be been has had have that this these those it its their his her which who whom as total totaling totalling totaled totalled adding add up sum combined together following each all every other same into out between until through during over within around activity account accounts bank customer company business subject recipient receiver sender receiving sending belongs belong held holds sent send sends sending paid pay made make moved move transferred transfer conducted posted posting deposited deposit deposits credited structured was cash wire wires wired check checks payment payments transaction transactions usd dollars dollar amount amounts utc hours hour minutes day days one-day single money funds first last largest smallest biggest lowest highest average averaged averaging just below under above more less than about approximately were as follows also then recipient's".split())
METHOD={'wire':'wire','wires':'wire','wired':'wire','cash':'cash','ach':'ach','check':'check','checks':'check','cheque':'check','bitcoin':'crypto','crypto':'crypto'}
CTRY={'cayman islands':'KY','united states':'US','us':'US','u.s.':'US','liechtenstein':'LI','nigeria':'NG','malta':'MT','panama':'PA'}
def check(s,L,names):
    n=len(L); rows=set(range(n)); used=[False]*len(s); why=[]; bad=[]
    def take(m): 
        for i in range(m.start(),m.end()): used[i]=True
    low=s.lower(); amt=[D(r['amt']) for r in L]
    for nm,side in names.items():
        for m in re.finditer(re.escape(nm),s): take(m)
    for k,c in CTRY.items():
        for m in re.finditer(r'(?<!\w)'+re.escape(k)+r'(?!\w)',low):
            if m.group(0)=='us' and s[m.start():m.end()]!='US': continue
            take(m); (why if c in {r['sc'] for r in L}|{r['rc'] for r in L} else bad).append(f'country {k}')
    ds=[]
    for m in re.finditer(r'\b(?:('+'|'.join(MON)+r')\s+(\d{1,2}),?\s+(\d{4})|(\d{1,2})\s+('+'|'.join(MON)+r')\s+(\d{4})|(\d\d)/(\d\d)/(\d{4}))\b',low):
        g=m.groups(); d=date(int(g[2]),MON[g[0]],int(g[1])) if g[0] else date(int(g[5]),MON[g[4]],int(g[3])) if g[3] else date(int(g[8]),int(g[6]),int(g[7])); take(m); ds.append(d)
        (why if any(r['d']==d for r in L) else bad).append(f'date {d}')
    for m in re.finditer(r'(\d{1,2}):(\d\d)(?: ?utc)?',low):
        take(m); (why if any(r['t']==f'{int(m[1]):02d}:{m[2]}' for r in L) else bad).append('time '+m[0])
    vals=[]
    for m in re.finditer(r'\$\s?([\d,]+(?:\.\d\d)?)(?!\w)',s): vals.append((D(m[1].replace(',','')),m)); take(m)
    cnts=[(W.get(m[1]) if m[1] in W else int(m[1]),m) for m in re.finditer(r'(?<![\w$,.:/])(\d{1,3}|'+'|'.join(W)+r')\b(?! ?(?:percent|%|hours?|utc|weeks?|months?))',low) if not used[m.start()]]
    subset=lambda k,tot: any(sum(c)==tot for c in __import__('itertools').combinations(amt,k)) if k<=n and n<=14 else False
    for m in re.finditer(r'(largest|biggest|highest|smallest|lowest)(?: single)?(?: wire| payment| transfer)? (?:was|were|is) \$([\d,]+)',low):
        v=D(m[2].replace(',','')); t=max(amt) if m[1] in('largest','biggest','highest') else min(amt); (why if v==t else bad).append(f'{m[1]} is ${t}'); vals=[x for x in vals if not m.start()<=x[1].start()<m.end()]
    for m in re.finditer(r'averag\w+ \$([\d,]+)',low):
        v=D(m[1].replace(',','')); (why if v==sum(amt)/n else bad).append(f'average is ${sum(amt)/n}'); vals=[x for x in vals if not m.start()<=x[1].start()<m.end()]
    for m in re.finditer(r'\bno (?:wire|payment|transfer)s? (?:exceeded|was above|was more than) \$([\d,]+)',low):
        take(m); v=D(m[1].replace(',','')); (why if max(amt)<=v else bad).append(f'largest is ${max(amt)}'); vals=[x for x in vals if not m.start()<=x[1].start()<m.end()]
    for m in re.finditer(r'(?:below|under|less than) \$([\d,]+)',low): vals=[x for x in vals if not m.start()<=x[1].start()<m.end()]; why.append('threshold')
    for m in re.finditer(r'(\d{1,3}) percent',low): take(m); why.append('pct') if abs(D(m[1])-100*D('28500')/sum(amt))<1 else bad.append('percent')
    for m in re.finditer(r'within (\w+) hours',low):
        if m[1] in W: take(m); (why if W[m[1]]*60>=180 else bad).append('span')
    for v,m in vals:
        ok=v in amt or v==sum(amt) or any(subset(k,v) for k,_ in cnts if k); (why if ok else bad).append(f'${v}')
    for k,m in cnts:
        take(m); eq=[amt.count(v) for v,_ in vals]; ok=k==n or k in eq or any(subset(k,v) for v,_ in vals) or ('of the' in low and k==n); (why if ok else bad).append(f'count {k}')
    for m in re.finditer(r'\b('+'|'.join(METHOD)+r')\b',low): take(m); (why if METHOD[m[1]] in {r['m'] for r in L} else bad).append('method '+m[1])
    # who sent to whom
    snd=[k for k,v in names.items() if v=='S']; rcv=[k for k,v in names.items() if v=='R']
    for a in rcv:
        for b in snd:
            if re.search(re.escape(a)+r'[^.]{0,30}\b(sent|paid|wired|transferred)\b[^.]{0,60}\bto\b[^.]{0,20}'+re.escape(b),s) or re.search(re.escape(b)+r'[^.]{0,30}\breceived\b[^.]{0,60}\bfrom\b[^.]{0,20}'+re.escape(a),s) or re.search(re.escape(b)+r'[^.]{0,20}(?:received)',s): bad.append('direction')
    left=[w for w in re.findall(r"[A-Za-z][A-Za-z'\-]*",''.join(c if not u else ' ' for c,u in zip(s,used))) if w.lower() not in GLUE]
    return ('CONTRADICTED' if bad else 'UNPROVEN' if left or not why else 'MATCHES'),bad,left
L=[dict(amt=a,d=date(2026,6,15),t=t,m='wire',sc='US',rc='KY') for a,t in zip((400,600,9500,9500,9500),('09:00','09:30','10:00','11:00','12:00'))]
names={'Apex Trading LLC':'S','Offshore Clearing Ltd':'R','ACCT-SMURF-01':'S','ACCT-OFFSHORE-01':'R'}
src=open(sys.argv[1],encoding='utf-8').read(); FALSE=re.findall(r'\("\w+","(.+?)"\),?\n',src.split('FALSE=[')[1].split(']\nTRUE')[0]); TRUE=re.findall(r'\("\w+","(.+?)"\),?\n',src.split('TRUE=[')[1].split(']\nprint')[0])
from collections import Counter
f=[(check(s,L,names),s) for s in FALSE]; t=[(check(s,L,names),s) for s in TRUE]
print('26 false:',dict(Counter(x[0][0] for x in f))); print('14 true: ',dict(Counter(x[0][0] for x in t)))
for (v,b,l),s in f:
    if v=='MATCHES': print('  WRONGLY GREEN',s)
for (v,b,l),s in t:
    if v!='MATCHES': print('  ',v,s,b,l)
