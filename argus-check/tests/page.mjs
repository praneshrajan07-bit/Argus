// Runs the script of a proof page outside a browser, with just enough of a page for it, and prints what a reader would see.
import { readFileSync } from "node:fs";

class Element {
  constructor(tag = "div") { Object.assign(this, { tagName: tag.toUpperCase(), children: [], attributes: {}, dataset: {}, value: "", listeners: {} }); this.classList = { add() {}, remove() {}, toggle() {} }; }
  setAttribute(name, value) { this.attributes[name] = value; if (name.startsWith("data-")) this.dataset[name.slice(5)] = String(value); }
  addEventListener(name, run) { this.listeners[name] = run; }
  append(...more) { this.children.push(...more); }
  after() {} remove() {} replaceWith() {} scrollTo() {} scrollIntoView() {} focus() {} blur() {}
  replaceChildren(...more) { this.children = more; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  get textContent() { return this.children.map((c) => (c instanceof Element ? c.textContent : String(c))).join(""); }
  set textContent(text) { this.children = [text]; }
}
const html = readFileSync(process.argv[2], "utf8"), scripts = [...html.matchAll(/<script(?: [^>]*)?>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const named = new Map(), byId = (id) => { if (!named.has(id)) named.set(id, new Element()); return named.get(id); };
byId("data").textContent = scripts[0];
globalThis.document = { getElementById: byId, createElement: (tag) => new Element(tag), createElementNS: (_, tag) => new Element(tag), querySelector: () => null, querySelectorAll: () => [], body: new Element("body") };
globalThis.matchMedia = () => ({ matches: true });
globalThis.getSelection = () => null;
const { record, state, confirmFrom } = new Function(`${scripts[1]}\nreturn { record, state, confirmFrom };`)();
for (const id of ["verdict", "confirm", "report", "missing", "unread", "yours", "points", "words", "record", "foot"]) console.log(`${id}: ${byId(id).textContent}`);
console.log(`saved: ${JSON.stringify(record())}`);
if (state.result) { // a record in which everything is confirmed but the first point ticks the same points the next time
  for (const p of state.result.premises.slice(1)) state.agreed.add(p.says);
  const earlier = record();
  state.agreed.clear();
  confirmFrom(earlier);
  console.log(`again: ${state.agreed.size} of ${state.result.premises.length}`);
}
