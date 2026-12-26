import subprocess,json,sys
p=subprocess.Popen([sys.argv[1],'serve','--mcp-stdio'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
def call(i,m,pr=None):
    p.stdin.write(json.dumps({"jsonrpc":"2.0","id":i,"method":m,"params":pr or {}})+"\n"); p.stdin.flush(); return json.loads(p.stdout.readline())
r=call(1,"initialize",{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}); print(r.get('result',{}).get('serverInfo'),r.get('result',{}).get('protocolVersion'))
p.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"})+"\n"); p.stdin.flush()
t=call(2,"tools/list"); print(len(t['result']['tools']),'tools:'); [print(' -',x['name'],'|',x['description'][:120]) for x in t['result']['tools']]
p.kill()
