import { loadPyodide } from '/pyodide/pyodide.mjs';
self.addEventListener('securitypolicyviolation',e=>postMessage('BLOCKED (worker) '+e.violatedDirective+' '+e.blockedURI));
try{
 const py=await loadPyodide({indexURL:'/pyodide/'}); postMessage('python ready in the tab');
 await py.loadPackage(['pydantic','cryptography','tzdata','sqlite3','ssl'],{messageCallback:()=>{}}); postMessage('libraries ready');
 for(const f of ['argus_verify-1.1.0-py3-none-any.whl','rfc8785-0.1.4-py3-none-any.whl']) py.unpackArchive(await (await fetch('/'+f)).arrayBuffer(),'wheel');
 for(const f of ['unit21_alert.csv','claim_ir.json']) py.FS.writeFile('/tmp/'+f,new Uint8Array(await (await fetch('/'+f)).arrayBuffer()));
 postMessage(await py.runPythonAsync(`
import time; t=time.perf_counter()
from argus_verify import kernel
led=kernel.coerce_ledger("/tmp/unit21_alert.csv",intake_map="auto"); r=kernel.verify(led,"/tmp/claim_ir.json"); t1=time.perf_counter()
b=kernel.seal(led,"/tmp/claim_ir.json",out_path="/tmp/x.zip"); t2=time.perf_counter()
t3=time.perf_counter(); r2=kernel.verify(led,"/tmp/claim_ir.json"); t4=time.perf_counter()
import os; f"engine import + first check {1000*(t1-t):.0f} ms ({r.status}); seal {1000*(t2-t1):.0f} ms, {os.path.getsize('/tmp/x.zip')} bytes; repeat check {1000*(t4-t3):.0f} ms"
`)); postMessage('DONE');
}catch(e){postMessage('FAILED '+String(e.message||e).slice(-600))}
