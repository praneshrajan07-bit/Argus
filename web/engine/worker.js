// The checker, in a thread of its own, so that typing never waits for it. It is the same Python engine as on the command
// line, run by Pyodide. Every file it needs lies beside this one and is compared with its fingerprint. It can ask for
// nothing else: see `fetch` below. Files that are right are kept on this device, so a later visit needs no network.

const here = new URL("./", self.location.href);
const say = (message) => self.postMessage(message);
const known = new Map();
let done = 0;
let total = 0;

const networkFetch = self.fetch.bind(self);

const pause = (ms) => new Promise((over) => setTimeout(over, ms));
const TRIES = 5;
const SILENCE = 30_000; // a connection that sends nothing for this long is taken for broken

/** One file, asked for again when the connection breaks off or something else arrives than was built. */
async function bytesOf(file) {
  const address = new URL(file.name + (file.gzip ? ".gz" : ""), here).href;
  for (let attempt = 1; ; attempt++) {
    const mine = { bytes: 0 };
    try {
      return await arrived(file, address, mine, attempt === 1 ? "default" : "reload");
    } catch (error) {
      done = Math.max(0, done - mine.bytes);
      say({ kind: "progress", done, total });
      await kept((cache) => cache.delete(address)); // whatever is there under this name is not to be served again
      if (attempt === TRIES) throw new Error(`The connection broke off while ${file.name} was on its way. ${error?.message ?? error}`);
      await pause(400 * 2 ** (attempt - 1));
    }
  }
}

/** The list of files and the script have no fingerprint to go by here. They are asked for again when the connection breaks off, too. */
async function insist(name, ask) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await ask(attempt === 1 ? "default" : "reload");
    } catch (error) {
      if (attempt === TRIES) throw new Error(`The connection broke off while ${name} was on its way. ${error?.message ?? error}`);
      await pause(400 * 2 ** (attempt - 1));
    }
  }
}

async function listOfFiles(how) {
  const response = await networkFetch(new URL("files.json", here).href, { credentials: "omit", cache: how, signal: AbortSignal.timeout(SILENCE) });
  if (!response.ok) throw new Error(`The server answered ${response.status}.`);
  return await response.json();
}

/** What is kept on this device for the next visit. A private window may keep nothing, and that is no reason to stop. */
async function kept(act) {
  try {
    if ("caches" in self) await act(await caches.open("argus-engine-v1"));
  } catch {
    /* not allowed, or the disk is full */
  }
}

/** `how`: "reload" goes past the browser's own store, where a damaged copy would otherwise stay for good. */
async function arrived(file, address, mine, how) {
  const stop = new AbortController();
  let timer = setTimeout(() => stop.abort(), SILENCE);
  const parts = [];
  try {
    const response = await networkFetch(address, { credentials: "omit", cache: how, signal: stop.signal });
    if (!response.ok) throw new Error(`The server answered ${response.status} for ${file.name}.`);
    const reader = response.body.getReader();
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
      clearTimeout(timer);
      timer = setTimeout(() => stop.abort(), SILENCE);
      parts.push(chunk.value);
      mine.bytes += chunk.value.byteLength;
      done += chunk.value.byteLength;
      say({ kind: "progress", done, total });
    }
  } finally {
    clearTimeout(timer);
  }
  const served = new Blob(parts);
  // A server may have unpacked the file on the way ("Content-Encoding"); the first two bytes tell.
  const start = new Uint8Array(await served.slice(0, 2).arrayBuffer());
  const packed = file.gzip && start[0] === 0x1f && start[1] === 0x8b;
  const raw = packed ? await new Response(served.stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer() : await served.arrayBuffer();
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", raw))].map((b) => b.toString(16).padStart(2, "0")).join("");
  if (digest !== file.sha256) throw new Error(`${file.name} did not arrive as it was built.`);
  await kept((cache) => cache.put(address, new Response(served, { headers: { "Content-Type": "application/octet-stream" } })));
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
  const manifest = await insist("files.json", listOfFiles);
  const fetched = manifest.files.filter((file) => !file.script); // the two scripts are loaded by `import`
  total = fetched.reduce((sum, file) => sum + file.bytes, 0);
  for (const file of fetched) known.set(file.name, bytesOf(file));
  await Promise.all(known.values());
  say({ kind: "starting" });
  await kept(async (cache) => {
    for (const old of await cache.keys()) if (!old.url.startsWith(here.href)) await cache.delete(old); // an earlier version
  });

  const { loadPyodide } = await insist("pyodide.mjs", () => import(new URL("pyodide.mjs", here).href));
  const python = await loadPyodide({ indexURL: here.href });
  await python.loadPackage(["pydantic", "cryptography", "tzdata"], { messageCallback: () => {}, errorCallback: () => {} });
  const libraries = python.runPython("import site; site.getsitepackages()[0]");
  for (const name of ["argus.zip", "rfc8785-0.1.4-py3-none-any.whl"]) python.unpackArchive(await known.get(name), "zip", { extractDir: libraries });
  python.runPython("import importlib; importlib.invalidate_caches()\nfrom argus_verify.report_session import ReportSession\nsession = ReportSession()");
  known.clear();
  // The scripts came by `import` and may have gone past the service worker on a first visit. Without them the next visit needs a network.
  void kept(async (cache) => {
    for (const name of ["files.json", "worker.js", ...manifest.files.filter((file) => file.script).map((file) => file.name)]) {
      const address = new URL(name, here).href;
      if (!(await cache.match(address))) await cache.add(address);
    }
  });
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
