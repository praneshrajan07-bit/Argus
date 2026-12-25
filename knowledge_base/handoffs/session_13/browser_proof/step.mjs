import { loadPyodide } from "pyodide"; import fs from "node:fs";
const py=await loadPyodide({packageCacheDir:"./cache"}); await py.loadPackage(["pydantic","cryptography","tzdata","sqlite3","ssl"],{messageCallback:()=>{}});
for (const w of fs.readdirSync("wheels")) py.unpackArchive(new Uint8Array(fs.readFileSync("wheels/"+w)),"wheel");
const dir=process.argv[2]; py.FS.mkdirTree("/p"); for (const f of ["unit21_alert.csv","claim_ir.json","bank_sop.yaml"]) py.FS.writeFile("/p/"+f,new Uint8Array(fs.readFileSync(dir+"/"+f)));
const steps=process.argv.slice(3); for (const s of steps){ try{ const t=performance.now(); const r=await py.runPythonAsync(s); console.log("OK  ",Math.round(performance.now()-t)+"ms",s.slice(0,90).replace(/\n/g,"; "),"->",String(r).slice(0,160)); }catch(e){ console.log("FAIL",s.slice(0,90).replace(/\n/g,"; "),"->",String(e.message||e).slice(-420)); break; } }
