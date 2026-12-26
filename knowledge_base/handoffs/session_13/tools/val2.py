import sys, re, pathlib
from lxml import etree
root=pathlib.Path(sys.argv[1]).resolve(); xsd=root/sys.argv[2]
class R(etree.Resolver):
    def resolve(self, url, pubid, ctx):
        n=url.replace('\\','/').split('/')[-1]
        if url.rstrip('/').endswith('codes'): n='FinCENReferenceCodes.xsd'
        for p in root.rglob(n): return self.resolve_filename(str(p),ctx)
p=etree.XMLParser(load_dtd=False,no_network=True); p.resolvers.add(R())
s=etree.XMLSchema(etree.parse(str(xsd),p)); print('official schema compiled:',xsd.name)
for f in sys.argv[3:]:
    d=etree.parse(f); ok=s.validate(d); print(('VALID   ' if ok else 'INVALID ')+f.replace('\\','/').split('/')[-1], len(s.error_log),'errors')
    for e in list(s.error_log)[:12]: print('   line',e.line,re.sub(r'\{[^}]*\}','',e.message)[:260])
