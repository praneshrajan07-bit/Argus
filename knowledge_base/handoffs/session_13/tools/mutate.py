"""Change one fact in every confirmed sentence. A changed sentence must not stay green unless it is still true for another reason; list all that do."""
import sys, pathlib, re, collections
from argus_verify.adapters.statement import read_statement
from argus_verify.report_check import check_text
from argus_verify.report_records import Records
WORDS = {"received":"sent","sent":"received","deposits":"withdrawals","deposit":"withdrawal","largest":"smallest","smallest":"largest","first":"last","last":"first","before":"after","after":"before","highest":"lowest",
 "lowest":"highest","outgoing":"incoming","incoming":"outgoing","under":"over","below":"above","above":"below","exceeded":"fell below","cash":"check","wire":"check","wires":"checks","two":"three","three":"four","four":"five","five":"six","six":"seven","seven":"eight","one":"two",
 "all":"none","every":"no","no":"every","each":"no","next":"same","same":"next","following":"previous","credited":"debited","debited":"credited","total":"average","totaling":"averaging","averaged":"totaled","only":"","from":"to","to":"from","Monday":"Tuesday"}
def variants(text):
    for m in re.finditer(r"\$[\d,]+(?:\.\d\d)?", text):
        raw = m.group(0); digits = raw.replace("$","").replace(",","")
        value = float(digits); 
        for new in (value+100, value*1.1 if value<1000 else value-1000, value+1):
            if new<=0: continue
            yield "amount", text[:m.start()] + f"${new:,.2f}" + text[m.end():]
    for m in re.finditer(r"\b(January|February|March|April|May|June|July|August|September|October|November|December) (\d{1,2})\b", text):
        for d in (1,-1,7):
            day=int(m.group(2))+d
            if 1<=day<=28: yield "day", text[:m.start(2)] + str(day) + text[m.end(2):]
    for m in re.finditer(r"\b(\d{1,2})/(\d{1,2})/(\d{2,4})\b", text):
        day=int(m.group(2))+1
        if day<=28: yield "day", text[:m.start(2)] + str(day) + text[m.end(2):]
    for m in re.finditer(r"\b[A-Za-z]+\b", text):
        if m.group(0) in WORDS: yield "word", re.sub(r"  +"," ",text[:m.start()] + WORDS[m.group(0)] + text[m.end():])
    parts = re.findall(r"\$[\d,]+(?:\.\d\d)?", text)
    if len(parts)>1 and parts[0]!=parts[1]:
        a,b=parts[0],parts[1]; yield "swap", text.replace(a,"@@",1).replace(b,a,1).replace("@@",b,1)
tally=collections.Counter(); shown=0
for base in sys.argv[1:]:
    csv=pathlib.Path(base+".csv"); rec=Records(read_statement(csv).ledger)
    for line in pathlib.Path(base+".txt").read_text(encoding="utf-8").splitlines():
        if line[:2]!="T|": continue
        text=line[2:].strip()
        if check_text(text,rec).verdict!="MATCHES": continue
        for kind,changed in variants(text):
            v=check_text(changed,rec).verdict; tally[kind,v]+=1
            if v=="MATCHES": print(f"{csv.stem} {kind}: {changed}\n        was: {text}")
print(dict(tally))
