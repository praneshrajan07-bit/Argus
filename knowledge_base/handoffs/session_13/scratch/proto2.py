"""Feasibility sketch (scratch only): can plain rules find the slips in FinCEN's published narratives, from the text alone, without false alarms?"""
import re,sys
from decimal import Decimal as D
from itertools import combinations
M=r"\$\s?(\d{1,3}(?:,\d{3})+(?:\.\d{2})?|\d+(?:\.\d+)?)"
W={w:i for i,w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty".split())}
N=r"(\d{1,4}|"+"|".join(W)+r")"
NOUN=r"(?:cash |outgoing |incoming |outbound |ATM |structured |wire |transfer |check |mobile )*(deposits?|withdrawals?|wires?|wire transfers?|transfers?|checks?|debits?|purchases?)"
num=lambda s:D(s.replace(',','')); cnt=lambda s:W.get(s.lower()) if s.lower() in W else int(s)
def money(s): return f"${s:,.0f}" if s==int(s) else f"${s:,}"
def find(t):
    out=[]; t=re.sub(r'\n\s*\d{1,3}\s*\n','\n',t); t=re.sub(r'\b(Mr|Mrs|Ms|Dr|Inc|No|St|Jr|acct|approx)\.',r'\1',t); paras=[re.sub(r'\s+',' ',p) for p in re.split(r'\n\s*\n',t)]; t=re.sub(r'\s+',' ',t)
    # 1 a dollar amount written with a point where the thousands comma belongs
    for m in re.finditer(r"\$\d{1,3}\.\d{3}\b(?!,)",t): out.append(("amount written oddly",m.group(0),f"reads as ${m.group(0)[1:]}; probably ${m.group(0)[1:].replace('.',',')}"))
    # 2 the same account number written two ways
    acc=[(m.group(1),m.start()) for m in re.finditer(r"(?:account|acct\.?)\s*(?:number\s*)?#\s*([\dX-]{6,})",t,re.I)]
    names={}
    def owner(p):
        w=t[max(0,p-90):p]; c=re.findall(r"((?:[A-Z][a-z]+ ){1,3}(?:Corporation|Inc\.?|LLC|Doe)|[A-Z][a-z]+ Doe)",w+" "); return c[-1].strip() if c else None
    for a,p in acc: names.setdefault(a,set()).add(owner(p))
    def close(a,b):
        if a==b: return False
        if len(a)==len(b): return sorted(a)==sorted(b) or sum(x!=y for x,y in zip(a,b))==1
        s,l=sorted((a,b),key=len); return len(l)-len(s)==1 and any(l[:i]+l[i+1:]==s for i in range(len(l)))
    for a,b in combinations(sorted(names),2):
        if close(a,b) and (names[a]&names[b])-{None}: out.append(("account number written two ways",f"#{a} / #{b}",f"both for {', '.join((names[a]&names[b])-{None})}"))
    # 3 a stated range, then a subset range that falls outside it
    R=re.compile(r"(?:rang(?:ed|ing) (?:between|from)|between|for|of|range:?)\s*"+M+r"\s*(?:and|to|-|-)\s*"+M,re.I)
    rng=[(num(m.group(1)),num(m.group(2)),m.start(),m.group(0)) for m in R.finditer(t)]
    for m in re.finditer(N+r" of (?:the )?"+N+r" (?:deposits|wires|withdrawals|checks) ranged between "+M+" and "+M,t,re.I):
        lo,hi=num(m.group(3)),num(m.group(4)); prev=[r for r in rng if r[2]<m.start() and m.start()-r[2]<160]
        if prev and (hi>prev[-1][1] or lo<prev[-1][0]): out.append(("range outside its own limits",m.group(0),f"but all of them were said to be between {money(prev[-1][0])} and {money(prev[-1][1])}"))
    # 4 count x range cannot reach the stated total
    T=re.compile(N+r" "+NOUN+r"(?:[^.$;:]{0,60}?)(?:,)? ?total(?:l?ing|ed)(?: approximately)? "+M,re.I)
    for m in T.finditer(t):
        n=cnt(m.group(1)); tot=num(m.group(3)); kind=m.group(2).lower().rstrip('s').split()[-1]
        cands=[]
        for lo,hi,p,txt in rng:
            seg=t[max(0,p-150):p]
            if re.search(kind+'|amounts',seg,re.I) and re.search(r"each|all |individual",seg,re.I): cands.append((abs(p-m.start()),lo,hi,p))
        if cands:
            d,lo,hi,p=min(cands)
            if d<4000 and (tot>n*hi or tot<n*lo): out.append(("total impossible",m.group(0),f"{n} at {money(lo)}-{money(hi)} each is {money(n*lo)} to {money(n*hi)}, not {money(tot)}"))
    return out
docs={}
g=open('narr.txt',encoding='utf-8',errors='replace').read()
parts=re.split(r"\n\s*Example ?# ?(\d)\s*\n",g); 
for i in range(1,len(parts)-1,2): docs[f"2003 guidance, sample {(i+1)//2} (ex. #{parts[i]})"]=parts[i+1].split("Comments:")[0]
b=open('best_full.txt',encoding='utf-8',errors='replace').read()
cut=lambda a,z:b[b.index(a):b.index(z)]
i0=b.index("Mr. Smith opened the account"); docs["2024+ page, running example (Smith)"]=b[i0:b.index("SUSPICIOUS ACTIVITY REPORT NARRATIVE")]
ex=[m.start() for m in re.finditer(r"\nExample [123]: (?:Structuring \(|Elder Fin|Business Email Compromise \()",b)]+[b.index("The Top 20 SAR Narrative Mistakes")]
for i in range(3): docs[f"2024+ page, model narrative {i+1}"]=b[ex[i]:ex[i+1]]
tot=0
for k,v in docs.items():
    f=find(v); tot+=len(f); print(f"{k}: {len(v.split())} words, {len(f)} finding(s)")
    for x in f: print("    ",x[0],"|",x[1][:150],"|",x[2])
print("documents",len(docs),"findings",tot)
