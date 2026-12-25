import sys, xmlschema, re
s=xmlschema.XMLSchema11(sys.argv[1], validation='lax'); print('goAML schema loaded; build errors',len(s.all_errors))
errs=list(s.iter_errors(sys.argv[2])); print(len(errs),'errors')
seen=set()
for e in errs:
    k=(re.sub(r'\[\d+\]','',e.path or ''),(e.reason or '')[:60])
    if k in seen: continue
    seen.add(k); print(' -',(e.path or '')[-80:],'|',(e.reason or '')[:200].replace('\n',' '))
    if len(seen)>16: break
