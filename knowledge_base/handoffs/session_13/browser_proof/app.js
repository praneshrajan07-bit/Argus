const o=document.getElementById('o'); const t0=performance.now(); const say=s=>{o.textContent+="\n"+Math.round(performance.now()-t0)+" ms  "+s};
addEventListener('securitypolicyviolation',e=>say('BLOCKED BY POLICY '+e.violatedDirective+' '+e.blockedURI));
const p=globalThis.trustedTypes?trustedTypes.createPolicy('argus-engine',{createScriptURL:u=>{if(u!=='/worker.js')throw new TypeError('no');return u}}):{createScriptURL:u=>u};
const w=new Worker(p.createScriptURL('/worker.js'),{type:'module'}); w.onmessage=e=>{say(e.data); if(e.data==='DONE'||String(e.data).startsWith('FAILED')) fetch('/log?'+encodeURIComponent(o.textContent))}; w.onerror=e=>say('WORKER ERROR '+e.message);
