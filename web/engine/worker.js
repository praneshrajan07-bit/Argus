// The checker, in a thread of its own, so that typing never waits for it. It is the same Python engine as on the command
// line, run by Pyodide. Every file it needs lies beside this one and is compared with its fingerprint. It can ask for
// nothing else: see `fetch` below. The service worker keeps the files, so a later visit needs no network.

const here = new URL("./", self.location.href);
const say = (message) => self.postMessage(message);
const known = new Map();
let done = 0;
let total = 0;

const networkFetch = self.fetch.bind(self);

async function bytesOf(file) {
  const response = await networkFetch(new URL(file.name + (file.gzip ? ".gz" : ""), here).href, { credentials: "omit" });
  if (!response.ok) throw new Error(`The server answered ${response.status} for ${file.name}.`);
  const parts = [];
  const reader = response.body.getReader();
  for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
    parts.push(chunk.value);
    done += chunk.value.byteLength;
    say({ kind: "progress", done, total });
  }
  const served = new Blob(parts);
  // A server may have unpacked the file on the way ("Content-Encoding"); the first two bytes tell.
  const start = new Uint8Array(await served.slice(0, 2).arrayBuffer());
  const packed = file.gzip && start[0] === 0x1f && start[1] === 0x8b;
  const raw = packed ? await new Response(served.stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer() : await served.arrayBuffer();
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", raw))].map((b) => b.toString(16).padStart(2, "0")).join("");
  if (digest !== file.sha256) throw new Error(`${file.name} did not arrive as it was built.`);
  return raw;
}

const TYPES = { ".wasm": "application/wasm", ".json": "application/json" };

// Python and its libraries ask for files through `fetch`. They get the ones listed for this version, and nothing else.
self.fetch = async (asked) => {
  const url = new URL(typeof asked === "string" ? asked : (asked.url ?? asked.href), here);
  const name = decodeURIComponent(url.pathname.split("/").pop());
  const raw = url.origin === self.location.origin ? known.get(name) : undefined;
  if (!raw) throw new TypeError(`This page loads nothing from elsewhere: ${url.href}`);
  return new Response(await raw, { headers: { "Content-Type": TYPES[name.slice(name.lastIndexOf("."))] ?? "application/octet-stream" } });
};

async function start() {
  const manifest = await (await networkFetch(new URL("files.json", here).href, { credentials: "omit" })).json();
  const fetched = manifest.files.filter((file) => !file.script); // the two scripts are loaded by `import`
  total = fetched.reduce((sum, file) => sum + file.bytes, 0);
  for (const file of fetched) known.set(file.name, bytesOf(file));
  await Promise.all(known.values());
  say({ kind: "starting" });

  const { loadPyodide } = await import(new URL("pyodide.mjs", here).href);
  const python = await loadPyodide({ indexURL: here.href });
  await python.loadPackage(["pydantic", "cryptography", "tzdata"], { messageCallback: () => {}, errorCallback: () => {} });
  const libraries = python.runPython("import site; site.getsitepackages()[0]");
  for (const name of ["argus.zip", "rfc8785-0.1.4-py3-none-any.whl"]) python.unpackArchive(await known.get(name), "zip", { extractDir: libraries });
  python.runPython("import importlib; importlib.invalidate_caches()\nfrom argus_verify.report_session import ReportSession\nsession = ReportSession()");
  known.clear();
  return python.globals.get("session");
}

const session = start();
session.then(
  () => say({ kind: "ready" }),
  (error) => say({ kind: "failed", why: String(error?.message ?? error).slice(-400) }),
);

self.onmessage = async ({ data }) => {
  try {
    const answer = (await session).handle(JSON.stringify(data.ask));
    say({ kind: "answer", id: data.id, answer: JSON.parse(answer) });
  } catch (error) {
    say({ kind: "answer", id: data.id, answer: { ok: false, problem: "The checker stopped on this. Nothing was marked. Please reload the page.", why: String(error?.message ?? error).slice(-400) } });
  }
};
