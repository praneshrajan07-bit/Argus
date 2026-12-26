// Uses the public page the way a person does, in a real Chrome, with the public site's own security rules.
//
//   node web/scripts/try_the_page.mjs [name of a part ...]
//
// It needs web/dist (with the engine in it), Python and Chrome, and nothing else: it speaks to Chrome over its own protocol.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const PYTHON = process.env.PYTHON ?? [join(ROOT, ".venv/Scripts/python.exe"), join(ROOT, ".venv/bin/python")].find(existsSync) ?? "python3";
const CHROME = process.env.CHROME ?? ["C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find(existsSync);
const NEWCOMER = join(ROOT, "tests/fixtures/newcomer");
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const left = [];

function must(what, holds, detail = "") {
  if (!holds) throw new Error(`${what}${detail === "" ? "" : `\n      ${String(detail).slice(0, 900)}`}`);
}

async function serve(slow = 0, { flaky = false, port = 20000 + Math.floor(Math.random() * 20000) } = {}) {
  const child = spawn(PYTHON, [join(ROOT, "scripts/serve_public_page.py"), "--port", String(port), "--slow", String(slow), ...(flaky ? ["--flaky"] : [])], { stdio: ["ignore", "pipe", "inherit"] });
  left.push(() => child.kill());
  await new Promise((ready) => child.stdout.once("data", ready));
  return { port, url: `http://127.0.0.1:${port}/`, stop: async () => { child.kill(); await wait(300); } };
}

/** One browser with one page, and what it did: requests, messages, downloads, dialogs, new tabs. */
async function browser({ width = 1280, height = 900 } = {}) {
  const profile = mkdtempSync(join(tmpdir(), "argus-page-"));
  const saved = mkdtempSync(join(tmpdir(), "argus-saved-"));
  const child = spawn(CHROME, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", ...(process.env.CI ? ["--no-sandbox"] : []), "about:blank"], { stdio: "ignore" });
  const portFile = join(profile, "DevToolsActivePort");
  for (let i = 0; i < 1200 && !existsSync(portFile); i++) await wait(50); // Chrome's very first start on a fresh machine can take half a minute
  await wait(100);
  const [port, path] = readFileSync(portFile, "utf8").split("\n");
  const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`);
  await new Promise((open, fail) => { socket.onopen = open; socket.onerror = fail; });
  const answers = new Map();
  const seen = { requests: [], errors: [], downloads: 0, finished: 0, choosers: [], dialogs: [] };
  let last = 0;
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => { const id = ++last; answers.set(id, { done, fail }); socket.send(JSON.stringify({ id, method, params, sessionId })); });
  socket.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.id) { const a = answers.get(m.id); answers.delete(m.id); return m.error ? a.fail(new Error(m.error.message)) : a.done(m.result); }
    if (m.method === "Network.requestWillBeSent") seen.requests.push(m.params.request.url);
    else if (m.method === "Runtime.exceptionThrown") seen.errors.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
    else if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") seen.errors.push(m.params.args.map((a) => a.value ?? a.description).join(" "));
    else if (m.method === "Log.entryAdded" && m.params.entry.level === "error") seen.errors.push(`${m.params.entry.text} ${m.params.entry.url ?? ""}`);
    else if (m.method === "Browser.downloadWillBegin") seen.downloads++;
    else if (m.method === "Browser.downloadProgress" && m.params.state === "completed") seen.finished++;
    else if (m.method === "Page.fileChooserOpened") seen.choosers.push(m.params.backendNodeId);
    else if (m.method === "Page.javascriptDialogOpening") { seen.dialogs.push(m.params.message); void send("Page.handleJavaScriptDialog", { accept: true }, m.sessionId); }
    else if (m.method === "Target.attachedToTarget" && m.sessionId) void send("Network.enable", {}, m.params.sessionId).catch(() => {}); // the worker's requests, too
  };
  const { targetInfos } = await send("Target.getTargets");
  const { targetId } = targetInfos.find((t) => t.type === "page");
  const page = (await send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
  const on = (method, params) => send(method, params, page);
  for (const domain of ["Page", "Runtime", "Network", "Log", "DOM"]) await on(`${domain}.enable`);
  await on("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
  await on("Page.setInterceptFileChooserDialog", { enabled: true });
  await on("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 700 });
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: saved, eventsEnabled: true });
  await send("Target.setDiscoverTargets", { discover: true });
  /** Tabs that the page has opened. */
  const tabs = async () => (await send("Target.getTargets")).targetInfos.filter((t) => t.type === "page" && t.targetId !== targetId);

  const run = async (code) => {
    const { result, exceptionDetails } = await on("Runtime.evaluate", { expression: `(async () => { ${code} })()`, awaitPromise: true, returnByValue: true, userGesture: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  /** A second tab in the same browser. */
  const another = async (url) => {
    const made = await send("Target.createTarget", { url });
    const { sessionId } = await send("Target.attachToTarget", { targetId: made.targetId, flatten: true });
    const there = (method, params) => send(method, params, sessionId);
    await there("Runtime.enable");
    const runThere = async (code) => {
      const { result, exceptionDetails } = await there("Runtime.evaluate", { expression: `(async () => { ${code} })()`, awaitPromise: true, returnByValue: true, userGesture: true });
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
      return result.value;
    };
    const untilThere = async (what, code, ms = 30000) => {
      for (const end = Date.now() + ms; Date.now() < end; await wait(50)) { const value = await runThere(`return (${code})`).catch(() => undefined); if (value) return value; }
      throw new Error(`Waited ${ms / 1000} s and it never came: ${what}`);
    };
    return { run: runThere, until: untilThere, on: there };
  };
  const until = async (what, code, ms = 60000) => {
    const end = Date.now() + ms;
    for (;;) {
      const value = await run(`return (${code})`).catch(() => undefined);
      if (value) return value;
      if (Date.now() > end) throw new Error(`Waited ${ms / 1000} s and it never came: ${what}\n      ${await run("return document.querySelector('.standing')?.innerText + ' / ' + document.querySelector('.loading')?.innerText").catch(() => "")}`);
      await wait(40);
    }
  };
  const it = {
    seen, run, until, on, saved, tabs, send, another,
    go: (url) => on("Page.navigate", { url }),
    ready: () => until("the checker is ready", "!document.querySelector('.loading') && !!document.querySelector('.standing')"),
    checked: async () => { await wait(230); await until("the check is done", "!/Checking|as soon as/.test(document.querySelector('.standing').innerText)"); return run("return document.querySelector('.standing').innerText"); },
    /** Type like a person: focus, select all, insert. */
    type: async (selector, text) => { await run(`const e = document.querySelector(${JSON.stringify(selector)}); e.focus(); e.select?.();`); await on("Input.insertText", { text }); },
    click: (label) => run(`const b = [...document.querySelectorAll('button, a')].find((e) => e.innerText.trim().startsWith(${JSON.stringify(label)}) && e.offsetParent); if (!b) throw new Error('No control called ' + ${JSON.stringify(label)}); b.click();`),
    give: async (nth, ...files) => { const { root } = await on("DOM.getDocument"); const { nodeIds } = await on("DOM.querySelectorAll", { nodeId: root.nodeId, selector: "input[type=file]" }); await on("DOM.setFileInputFiles", { nodeId: nodeIds[nth], files }); },
    files: () => readdirSync(saved).filter((f) => !f.endsWith(".crdownload")),
    download: async (label) => { const before = seen.finished; await it.click(label); for (let i = 0; i < 100 && seen.finished === before; i++) await wait(50); must(`"${label}" saves a file`, seen.finished > before); await wait(100); },
    close: async () => { await send("Browser.close").catch(() => {}); await wait(400); for (const folder of [profile, saved]) try { rmSync(folder, { recursive: true, force: true, maxRetries: 12, retryDelay: 250 }); } catch { /* Chrome lets go of its files late */ } },
  };
  left.push(() => child.kill());
  return it;
}

const own = (b) => (b.seen.requests.filter((u) => /^https?:/.test(u)));

const parts = {
  async "opens on the finished example, before the engine is there"() {
    const site = await serve(400);
    const b = await browser();
    const start = Date.now();
    await b.go(site.url);
    const line = await b.until("the finished example", "document.querySelector('.standing .line')?.innerText", 15000);
    const after = Date.now() - start;
    must("it shows the result", /^This sample is not ready to sign\. 3 statements are wrong\./.test(line), line);
    must("the engine is still on its way", await b.run("return !!document.querySelector('.loading')"));
    must("it says how far it is", /MB/.test(await b.until("the progress", "/MB/.test(document.querySelector('.loading')?.innerText) && document.querySelector('.loading').innerText")));
    // A change made now is not marked as checked, and is checked once the engine is there.
    await b.run("const t = document.querySelector('#report'); t.focus(); t.setSelectionRange(t.value.indexOf('81,300'), t.value.indexOf('81,300') + 6);");
    await b.on("Input.insertText", { text: "81,400" });
    must("an unchecked change has no marks", (await b.run("return document.querySelectorAll('.marks .agrees, .marks .wrong').length")) === 0);
    await b.close();
    await site.stop();
    return `readable after ${after} ms on a slow line`;
  },

  async "turns red as you type, and asks nobody"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    await wait(400);
    const before = own(b).length;
    await b.run("const t = document.querySelector('#report'); t.focus(); t.setSelectionRange(t.value.indexOf('81,300'), t.value.indexOf('81,300') + 6);");
    await b.on("Input.insertText", { text: "81,400" });
    const said = await b.checked();
    must("the changed number is found", /4 statements are wrong/.test(said), said);
    must("the number itself is marked", (await b.run("return [...document.querySelectorAll('.marks .exactly')].some((e) => e.innerText.includes('81,400'))")) === true);
    must("it says what was changed", /^1 change since it was opened/.test(await b.run("return document.querySelector('.changes summary').innerText")));
    await b.run("document.querySelector('.changes summary').click()");
    must("the old and the new words", /\$81,300 \$81,400/.test((await b.run("return document.querySelector('.changes li').innerText")).replace(/\s+/g, " ")), await b.run("return document.querySelector('.changes').innerText"));
    await b.download("Save the corrected text");
    must("the corrected text is what is on the page", readFileSync(join(b.saved, b.files().find((f) => f.endsWith("corrected.txt"))), "utf8").includes("$81,400"));
    await b.click("Undo all changes");
    must("undone", /3 statements are wrong/.test(await b.checked()) && !(await b.run("return !!document.querySelector('.changes')")));
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.checked();
    await b.give(1, join(NEWCOMER, "statement.csv"));
    await b.until("the newcomer's mistakes", "/[1-9] statements? (?:is|are) wrong/.test(document.querySelector('.standing').innerText) && document.querySelector('.records h2').innerText.startsWith('statement.csv')");
    must("all three planted mistakes are found", /3 statements are wrong/.test(await b.checked()), await b.run("return document.querySelector('.findings').innerText"));
    must("nothing was requested while files were opened and checked", own(b).length === before, own(b).slice(before).join(" "));
    must("everything came from this site", own(b).every((u) => u.startsWith(site.url)), own(b).filter((u) => !u.startsWith(site.url)).join(" "));
    must("the browser had nothing to complain about", b.seen.errors.length === 0, b.seen.errors.join("\n      "));
    await b.close();
    await site.stop();
    return `${before} requests, all to this site, and none after it was ready`;
  },

  async "signs, seals, and loses nothing"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.checked();
    await b.give(1, join(NEWCOMER, "statement.csv"));
    await b.until("the records", "document.querySelector('.records h2').innerText.startsWith('statement.csv')");
    await b.checked();
    await b.click("Sign and seal");
    must("an open statement blocks signing", /still need/.test(await b.until("the reason", "document.querySelector('.signing .trouble')?.innerText")) && !(await b.run("return !!document.querySelector('.sealed')")));
    await b.type(".signer input", "Ann Poe");
    const fields = await b.run("return document.querySelectorAll('.answers li').length");
    for (let i = 0; i < fields; i++) await b.type(`.answers li:nth-child(${i + 1}) .field:nth-child(2) input`, i === 0 ? "File" : `Case file 12, page ${i}`);
    await b.click("Sign and seal");
    must("a place that says nothing is not accepted", /1 statement still needs/.test(await b.until("the reason", "/1 statement/.test(document.querySelector('.signing .trouble')?.innerText) && document.querySelector('.signing .trouble').innerText")));
    await b.type(".answers li:nth-child(1) .field:nth-child(2) input", "Account opening form, page 2");
    await wait(500);

    // Close and open again: everything is still there.
    await b.on("Page.reload");
    await wait(300);
    await b.until("the kept work", "document.querySelector('.signer input')?.value === 'Ann Poe'");
    must("the report is kept", (await b.run("return document.querySelector('#report').value")).startsWith("Doe's Auto Sales"));
    must("the answers are kept", (await b.run("return document.querySelector('.answers li .field:nth-child(2) input').value")) === "Account opening form, page 2");
    await b.ready();
    await b.checked();
    await b.click("Sign and seal");
    const code = await b.until("the seal", "document.querySelector('.sealed code')?.innerText");
    await b.download("Save the sealed file");
    await b.download("Save the review sheet");
    must("each file says what it is for", /hand it in with the report/.test(await b.run("return document.querySelector('.keep').innerText")));
    must("the headline follows", /^Sealed\.|sealed all the same/.test(await b.run("return document.querySelector('.standing .line').innerText")), await b.run("return document.querySelector('.standing').innerText"));
    const name = b.files().find((f) => f.endsWith(".sealed.json"));
    const sheet = readFileSync(join(b.saved, b.files().find((f) => f.endsWith("sheet.html"))), "utf8");
    must("the sheet carries the same code and the answers", sheet.includes(code) && sheet.includes("Account opening form, page 2") && sheet.includes("Ann Poe"));

    const file = join(b.saved, name);
    await b.give(2, file);
    must("the sealed file is recognised", (await b.until("the answer", "document.querySelector('.sealed-check .standing')?.innerText")).includes(code));
    await b.download("Save its review sheet");
    const raw = readFileSync(file);
    const at = raw.indexOf("9,300");
    raw[at] = "8".charCodeAt(0);
    const changed = join(b.saved, "changed.sealed.json");
    writeFileSync(changed, raw);
    await b.give(2, changed);
    must("one changed byte is noticed", /was changed after it was sealed/.test(await b.until("the answer", "/changed\\.sealed/.test(document.querySelector('.sealed-check .standing')?.innerText) && document.querySelector('.sealed-check .standing').innerText")));

    // The seal is still there after closing the page, and says so when it no longer counts.
    await wait(500);
    await b.on("Page.reload");
    await wait(300);
    must("the seal survives a reload", (await b.until("the seal after a reload", "document.querySelector('.sealed code')?.innerText")) === code);
    await b.ready();
    await b.checked();

    // The filing: a draft while something is missing.
    await b.click("Make a FinCEN filing file");
    await b.run("const set = (l, v) => { const i = [...document.querySelectorAll('.filing .field')].find((f) => f.innerText.startsWith(l)).querySelector('input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(i, v); i.dispatchEvent(new Event('input', { bubbles: true })); }; set('Account number', '1234567'); set('Amount', '58,800'); set('Full name', 'Does Auto Sales');");
    await b.click("Make the filing file");
    const filed = await b.until("the filing", "(document.querySelector('.filing-result') ?? document.querySelector('.signing .trouble'))?.innerText");
    must("an incomplete filing is called a draft", /This is a draft\. FinCEN would not take it yet/.test(filed), filed);
    await b.download("Save the draft");
    must("the draft is named one", b.files().some((f) => f.includes("DRAFT")), b.files().join());

    // An edit after signing takes the seal away.
    await b.run("const t = document.querySelector('#report'); t.focus(); t.setSelectionRange(t.value.length, t.value.length);");
    await b.on("Input.insertText", { text: " One more sentence." });
    await b.checked();
    must("a later change takes the seal away", !(await b.run("return !!document.querySelector('.sealed')")));
    must("and the page says so", /no longer counts/.test(await b.run("return document.querySelector('.signing').innerText")));
    must("the browser had nothing to complain about", b.seen.errors.length === 0, b.seen.errors.join("\n      "));
    await b.close();
    await site.stop();
    return `seal code ${code}`;
  },

  async "takes care of the work on it"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    const own = join(ROOT, "tests/fixtures/newcomer_own");
    await b.give(0, join(own, "statement.csv"));
    must("a table is never taken for the report", /is a table, so it was opened as the bank/.test(await b.until("the note", "document.querySelector('.trouble')?.innerText")));
    const picture = join(b.saved, "photo.png");
    writeFileSync(picture, "not a report");
    await b.give(0, picture);
    must("a picture is no report", /photo\.png cannot be read here/.test(await b.until("the refusal", "/photo/.test(document.querySelector('.trouble')?.innerText) && document.querySelector('.trouble').innerText")));

    await b.give(0, join(own, "report.txt"));
    must("the four planted mistakes of a newcomer's own report are found, and no more", /4 statements are wrong/.test(await b.checked()), await b.checked());
    await b.type(".signer input", "Tess Example");
    const rows = await b.run("return [...document.querySelectorAll('.use-rows')].map((e) => e.innerText)");
    must("rows that are known need not be typed", rows.some((r) => /^Use rows? \d/.test(r)), rows.join(" | "));
    await b.run("document.querySelector('.use-rows').click()");
    must("they go into the field", /statement\.csv, rows? \d/.test(await b.run("return [...document.querySelectorAll('.answers .field:nth-child(2) input')].map((e) => e.value).join(' ')")));
    await wait(500);
    await b.on("Page.reload");
    await wait(300);
    must("it says whose work is shown", /This is the report that was left on this device on /.test(await b.until("the note", "document.querySelector('.left-here')?.innerText")));
    await b.ready();
    await b.checked();

    must("nothing was asked so far", b.seen.dialogs.length === 0, b.seen.dialogs.join());
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.until("the other report", "document.querySelector('#report').value.startsWith('Doe')");
    must("it asks before it puts another report in its place", b.seen.dialogs.length === 1 && /1 answer/.test(b.seen.dialogs[0]), b.seen.dialogs.join());
    await b.checked();
    must("the name of the last signer is gone", (await b.run("return document.querySelector('.signer input').value")) === "");
    must("the browser had nothing to complain about", b.seen.errors.length === 0, b.seen.errors.join("\n      "));
    await b.close();
    await site.stop();
    return "asks, warns, and forgets the last signer";
  },

  async "keeps two tabs apart"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.checked();
    await wait(500);
    const second = await b.another(site.url);
    must("the second tab says that it keeps nothing", /open in another tab/.test(await second.until("the note", "document.querySelector('.other-tab')?.innerText")));
    must("the second tab begins with the example", (await second.run("return document.querySelector('#report').value")).startsWith("Between February 1"));
    await second.until("the checker", "!document.querySelector('.loading')");
    await second.run("[...document.querySelectorAll('button')].find((e) => e.innerText.trim() === 'Start empty').click(); const t = document.querySelector('#report'); t.focus();");
    await second.on("Input.insertText", { text: "Six cash deposits were made in June 2003." });
    await wait(700);
    await b.on("Page.reload");
    await wait(300);
    await b.until("the first tab's work", "document.querySelector('#report')?.value.startsWith(\"Doe's Auto Sales\")");
    must("the second tab still has its own", (await second.run("return document.querySelector('#report').value")).startsWith("Six cash deposits"));
    must("the first tab still keeps", !(await b.run("return !!document.querySelector('.other-tab')")));
    must("the browser had nothing to complain about", b.seen.errors.length === 0, b.seen.errors.join("\n      "));
    await b.close();
    await site.stop();
    return "each has its own report, and only the first is kept";
  },

  async "gets through a bad connection"() {
    const site = await serve(0, { flaky: true });
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    must("nothing is said to have failed", !(await b.run("return !!document.querySelector('.failed')")));
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.checked();
    await b.close();
    await site.stop();

    // Cut off for good while it loads, and then the network comes back.
    const slow = await serve(300);
    const c = await browser();
    await c.go(slow.url);
    await c.until("the progress", "/MB/.test(document.querySelector('.loading')?.innerText)");
    await slow.stop();
    const said = await c.until("the failure", "document.querySelector('.failed')?.innerText", 45000);
    must("it says that the connection broke off", /broke off|broken off|no connection/.test(said), said);
    must("the example is still there", /3 statements are wrong/.test(await c.run("return document.querySelector('.standing').innerText")));
    const back = await serve(0, { port: slow.port });
    await c.click("Try again");
    await c.ready();
    await c.give(0, join(NEWCOMER, "report.txt"));
    await c.checked();
    await c.close();
    await back.stop();
    return "every file broke off or came damaged once; then cut for good and tried again";
  },

  async "works with the network cut"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.checked();
    await wait(1200);
    await site.stop();
    await b.on("Page.reload");
    await wait(500);
    await b.until("the page without a network", "!!document.querySelector('.standing')", 20000);
    await b.ready();
    must("the report is still there", (await b.run("return document.querySelector('#report').value")).startsWith("Doe's Auto Sales"));
    await b.give(1, join(NEWCOMER, "statement.csv"));
    await b.until("the check without a network", "/3 statements are wrong/.test(document.querySelector('.standing').innerText)", 20000);
    await b.close();
    return "opened, started and checked with the server gone";
  },

  async "fits a phone"() {
    const site = await serve();
    const b = await browser({ width: 360, height: 740 });
    await b.go(site.url);
    await b.ready();
    const wide = async () => b.run("return [...document.querySelectorAll('.check-page *')].filter((e) => e.getBoundingClientRect().right > innerWidth + 1 && !e.closest('.records-box')).map((e) => e.className || e.tagName).slice(0, 5)");
    must("nothing sticks out sideways", (await b.run("return document.documentElement.scrollWidth <= innerWidth")) && (await wide()).length === 0, (await wide()).join());
    must("every button is large enough for a finger", (await b.run("return [...document.querySelectorAll('button')].filter((e) => e.offsetParent && e.getBoundingClientRect().height < 40).length")) === 0);
    // Tapping a statement shows its answer right there.
    await b.run("const t = document.querySelector('#report'); t.focus(); t.setSelectionRange(5, 5); t.click();");
    must("the answer is on the screen", await b.until("the answer", "(() => { const r = document.querySelector('.answer-here')?.getBoundingClientRect(); return r && r.bottom <= innerHeight + 1 && r.top > 0; })()"));
    await b.close();
    await site.stop();
    return "360 pixels wide";
  },

  async "answers the page's own questions, and forgets when told to"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    const unclear = join(b.saved, "unclear.csv");
    writeFileSync(unclear, "Date,Description,Withdrawals,Deposits\n06/03/2003,CASH DEPOSIT,,9800.00\n06/04/2003,CASH DEPOSIT,,9800.00\n");
    await b.give(0, join(NEWCOMER, "report.txt"));
    await b.checked();
    must("a report of one's own is not compared with the example's records", /No records yet/.test(await b.run("return document.querySelector('.records h2').innerText")));
    await b.click("Open the bank’s statement");
    must("the empty table opens a file", b.seen.choosers.length === 1);
    await b.give(1, unclear);
    must("it asks one plain question", /mean June 3 or March 6/.test(await b.until("the question", "document.querySelector('.question')?.innerText")));
    await b.click("March 6 (day first)");
    await b.until("the records", "document.querySelector('.records-box')?.innerText.includes('2003-03-06')");
    await b.checked();
    must("it asks whose account it is", /Is Doe's Auto Sales the customer\?/.test(await b.until("the question", "document.querySelector('.question')?.innerText")));
    await b.click("No");
    await wait(100);
    must("a no is remembered", !/Is Doe's Auto Sales the customer/.test(await b.run("return document.querySelector('.question')?.innerText ?? ''")));
    must("after a no the right name can be typed", await b.run("return !!document.querySelector('.question input[name=holder]')"));
    await b.run("const field = document.querySelector('.question input[name=holder]'); field.value = 'Doe Auto'; field.form.requestSubmit()");
    await b.until("the name", "/account of Doe Auto, as you said/.test(document.querySelector('.records h2').innerText)");
    await b.click("Change this");
    await b.until("the question again", "!!document.querySelector('.question input[name=holder]') && !/as you said/.test(document.querySelector('.records h2').innerText)");
    await b.give(1, unclear);
    await b.until("the question", "document.querySelector('.question')?.innerText.includes('mean June 3')");
    await b.click("June 3 (month first)");
    await b.until("the records", "document.querySelector('.records-box')?.innerText.includes('2003-06-03')");
    await b.give(1, join(NEWCOMER, "report.txt"));
    must("a file that is no statement is refused in plain words", /cannot tell which columns/.test(await b.until("the reason", "document.querySelector('.trouble')?.innerText")));

    await b.click("Back to the example");
    await b.until("the example", "document.querySelector('#report').value.startsWith('Between February 1')");
    await b.click("Back to your report");
    await b.until("the report", "document.querySelector('#report').value.startsWith('Doe')");
    await wait(500);
    await b.click("Delete and start empty");
    must("it asks before it deletes", b.seen.dialogs.length === 1, b.seen.dialogs.join());
    must("the page is empty", (await b.run("return document.querySelector('#report').value")) === "" && /Nothing to check yet/.test(await b.checked()));
    await b.on("Page.reload");
    await wait(500);
    await b.until("the page", "!!document.querySelector('.standing')");
    await wait(500);
    must("nothing of it is left on the device", (await b.run("return document.querySelector('#report').value")).startsWith("Between February 1"));
    must("the browser had nothing to complain about", b.seen.errors.length === 0, b.seen.errors.join("\n      "));
    await b.close();
    await site.stop();
    return "questions, both ways back, and deleting";
  },

  async "every control does something"() {
    const site = await serve();
    const b = await browser();
    await b.go(site.url);
    await b.ready();
    await b.type(".signer input", "Ann Poe");
    const fields = await b.run("return document.querySelectorAll('.answers li').length");
    for (let i = 0; i < fields; i++) await b.type(`.answers li:nth-child(${i + 1}) .field:nth-child(2) input`, `Case file 12, page ${i}`);
    await b.click("Sign and seal");
    await b.until("the seal", "!!document.querySelector('.sealed')");
    await b.click("Make a FinCEN filing file");
    await b.run("const set = (l, v) => { const i = [...document.querySelectorAll('.filing .field')].find((f) => f.innerText.startsWith(l)).querySelector('input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(i, v); i.dispatchEvent(new Event('input', { bubbles: true })); }; set('Account number', '5678'); set('Amount', '263,450');");
    await b.click("Make the filing file");
    await b.until("the filing", "!!document.querySelector('.filing-result')");

    const LIST = "[...document.querySelectorAll('button, a[href], select, textarea, input:not([type=file])')].filter((e) => e.offsetParent)";
    const nameOf = "((e) => `${e.tagName.toLowerCase()} ${(e.getAttribute('aria-label') || e.closest('label')?.innerText || e.innerText || e.id).trim().replace(/\\s+/g, ' ').slice(0, 60)}`)";
    const names = await b.run(`return ${LIST}.map(${nameOf})`);
    const look = () => b.run(`return JSON.stringify([document.body.innerText, ${LIST}.map((e) => [e.value, e.getAttribute('aria-pressed'), e.getAttribute('aria-current'), e.getAttribute('aria-expanded')]), document.querySelector('.records-box')?.scrollTop])`);
    const dead = [];
    let pressed = 0;
    // What a press can take away is pressed before the presses that take it away: the filing form, then the sealed part, then
    // everything else, and at the very end the buttons that change what is on the page.
    // Of a group with one chosen, the chosen one comes last: pressing it first would rightly change nothing.
    const inside = await b.run(`return ${LIST}.map((e) => (e.closest('.filing') ? 0 : e.closest('.sealed') ? 1 : /empty|example/i.test(e.innerText) ? 5 : e.id === 'report' ? 4 : e.closest('.findings ol') ? 1.5 : e.closest('.tabs') ? 1.7 : 2)
      + (e.getAttribute('aria-pressed') === 'true' || e.hasAttribute('aria-current') ? 0.1 : 0))`);
    const order = names.map((name, index) => ({ name, index, when: inside[index] })).sort((x, y) => x.when - y.when);
    const gone = [];
    for (const { name, index } of order) {
      const before = { look: await look(), ...structuredClone({ d: b.seen.downloads, c: b.seen.choosers.length, g: b.seen.dialogs.length }), tabs: (await b.tabs()).length };
      const since = Date.now();
      const nth = names.slice(0, index).filter((n) => n === name).length;
      const kind = await b.run(`const e = ${LIST}.filter((e) => ${nameOf}(e) === ${JSON.stringify(name)})[${nth}]; if (!e) return 'gone'; e.scrollIntoView({ block: 'center' });
        if (e.tagName === 'SELECT') { e.selectedIndex = (e.selectedIndex + 1) % e.options.length; e.dispatchEvent(new Event('change', { bubbles: true })); return 'chosen'; }
        if (e.tagName === 'INPUT' || e.tagName === 'TEXTAREA') { e.focus(); if (e.type === 'date') { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, '2024-02-02'); e.dispatchEvent(new Event('input', { bubbles: true })); return 'chosen'; } e.setSelectionRange?.(0, 0); return 'typed'; }
        e.click(); return 'pressed';`);
      if (kind === "gone") { gone.push(name); continue; }
      if (kind === "typed") await b.on("Input.insertText", { text: "7" });
      let changed = false;
      for (let i = 0; i < 40 && !changed; i++) {
        await wait(50);
        changed = (await look()) !== before.look || b.seen.downloads > before.d || b.seen.choosers.length > before.c || b.seen.dialogs.length > before.g || (await b.tabs()).length > before.tabs;
      }
      pressed++;
      if (process.env.TELL) console.log(`      ${kind} ${name}: ${changed ? 'changed' : 'NOTHING'} (${Date.now() - since} ms)`);
      if (!changed) dead.push(name);
      const extra = await b.tabs();
      for (const tab of extra) await b.send("Target.closeTarget", { targetId: tab.targetId });
      if (extra.length) await b.on("Page.bringToFront"); // the new tab had the keyboard
      if (kind === "typed" || kind === "chosen") { await b.checked().catch(() => {}); }
    }
    must("every control does something", dead.length === 0, `these did nothing: ${dead.join(" | ")}`);
    must("none was missed, but for a field that the choice before it took away", gone.length <= 1, gone.join(" | "));
    must("it is more than a handful", pressed >= 40, `${pressed} pressed, of ${names.length}`);
    must("the browser had nothing to complain about", b.seen.errors.length === 0, b.seen.errors.join("\n      "));
    await b.close();
    await site.stop();
    return `${pressed} controls`;
  },
};

if (!CHROME) { console.error("No Chrome or Edge found. Set CHROME to its path."); process.exit(2); }
const wanted = process.argv.slice(2);
let failed = 0;
for (const [name, part] of Object.entries(parts)) {
  if (wanted.length && !wanted.some((w) => name.includes(w))) continue;
  const start = Date.now();
  try {
    const result = await part();
    console.log(`PASS  ${name} (${((Date.now() - start) / 1000).toFixed(1)} s): ${result}`);
  } catch (error) {
    failed++;
    console.log(`FAIL  ${name}: ${error.message}`);
  }
  for (const stop of left.splice(0)) stop();
}
process.exit(failed ? 1 : 0);
