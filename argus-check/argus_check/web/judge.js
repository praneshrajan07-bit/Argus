// The judge once more, for the browser: the same language as argus_check/judge.py, written a second time.
//
// The two are held against each other on hundreds of thousands of sentences (tests/test_twins.py), so a mistake in one
// shows up as a disagreement. It uses no library, sends nothing anywhere, and can be read from top to bottom.

export const VERSION = "0.1.0";
const MAX_REPORT = 200_000, MAX_TABLE = 50_000_000;

export class CannotRead extends Error {}
class CannotShow extends Error {}

// ── Exact fractions ────────────────────────────────────────────────────────────────────────────────────────────────

const gcd = (a, b) => { a = a < 0n ? -a : a; while (b) [a, b] = [b, a % b]; return a; };
class Q {
  constructor(n, d = 1n) { if (d < 0n) { n = -n; d = -d; } const g = gcd(n, d) || 1n; this.n = n / g; this.d = d / g; }
  plus(o) { return new Q(this.n * o.d + o.n * this.d, this.d * o.d); }
  minus(o) { return new Q(this.n * o.d - o.n * this.d, this.d * o.d); }
  times(o) { return new Q(this.n * o.n, this.d * o.d); }
  over(o) { return new Q(this.n * o.d, this.d * o.n); }
  abs() { return this.n < 0n ? new Q(-this.n, this.d) : this; }
  cmp(o) { const x = this.n * o.d - o.n * this.d; return x < 0n ? -1 : x > 0n ? 1 : 0; }
}
const q = (n) => new Q(BigInt(n));
const ZERO = q(0);
const sum = (list) => list.reduce((a, b) => a.plus(b), ZERO);
const most = (list) => list.reduce((a, b) => (b.cmp(a) > 0 ? b : a));
const least = (list) => list.reduce((a, b) => (b.cmp(a) < 0 ? b : a));

const SAME = { "\u00a0": " ", "\u202f": " ", "\u2009": " ", "“": '"', "”": '"', "’": "'", "‘": "'", "−": "-", "‑": "-", "\t": " " };
const same = (text) => text.replace(/[\u00a0\u202f\u2009“”’‘−‑\t]/g, (c) => SAME[c]);

// ── Numbers ────────────────────────────────────────────────────────────────────────────────────────────────────────

const NUMBER = /^([-+(]?)\s*([$€£¥₹]?)\s*([-+]?)([0-9]+(?:,[0-9]{2,3})*)(\.[0-9]+)?\s*([€£%]?)(\)?)$/;
const GROUPED = /^(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]{1,2}(?:,[0-9]{2})*,[0-9]{3}|[0-9]+)$/;

const WITH_COMMA = /^[^0-9]*(?:[0-9]{1,3}(?:[. ][0-9]{3})+|[0-9]+)(?:,[0-9]+)?[^0-9]*$/;

export function readNumber(text, comma = false) {
  text = same(text).trim();
  if (comma) {
    if (!WITH_COMMA.test(text)) return null;
    text = text.replace(/(?<=[0-9])[. ](?=[0-9])/g, "").replaceAll(",", ".");
  }
  const m = NUMBER.exec(text);
  if (!m || !GROUPED.test(m[4]) || (m[1] === "(") !== (m[7] === ")") || (m[2] && m[6])) return null;
  const places = (m[5] ?? ".").length - 1;
  const value = new Q(BigInt(m[4].replaceAll(",", "") + (m[5] ?? ".").slice(1)), 10n ** BigInt(places));
  const negative = m[1] === "-" || m[3] === "-" || m[1] === "(";
  return { value: negative ? new Q(-value.n, value.d) : value, places, unit: m[2] || m[6] };
}

function rounded(value, places) {
  const scale = 10n ** BigInt(places), a = value.abs();
  const whole = (2n * a.n * scale + a.d) / (2n * a.d);
  return new Q(value.n < 0n ? -whole : whole, scale);
}

export function say(value, places = 0, unit = "") {
  while (places < 6 && rounded(value, places).cmp(value) !== 0) places += 1;
  const digits = (rounded(value, places).abs().times(q(10n ** BigInt(places))).n).toString().padStart(places + 1, "0");
  const whole = digits.slice(0, digits.length - places).replace(/\B(?=(?:\d{3})+(?!\d))/g, ",");
  return (value.n < 0n ? "-" : "") + (unit === "%" ? "" : unit) + whole + (places ? "." + digits.slice(-places) : "") + (unit === "%" ? "%" : "");
}

// ── Dates, as days since 1970 ──────────────────────────────────────────────────────────────────────────────────────

const MONTH_NAMES = "January February March April May June July August September October November December".split(" ");
const MONTHS = new Map(MONTH_NAMES.map((name, i) => [name.toLowerCase(), i + 1]));
const SHORT = new Map([...[...MONTHS].map(([name, n]) => [name.slice(0, 3), n]), ["sept", 9], ...MONTHS]);
const CLOCK = "(?:[T ]\\s*[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\\.[0-9]+)?)?\\s*(?:[AaPp][Mm])?\\s*(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?$";
const ISO = new RegExp("^([0-9]{4})[-/]([0-9]{1,2})[-/]([0-9]{1,2})" + CLOCK);
const NUMERIC = new RegExp("^([0-9]{1,2})([/.-])([0-9]{1,2})\\2([0-9]{4}|[0-9]{2})" + CLOCK);
const DAY_THEN_MONTH = new RegExp("^([0-9]{1,2})[- ]([A-Za-z]+)\\.?[- ]([0-9]{4}|[0-9]{2})" + CLOCK);
const MONTH_THEN_DAY = new RegExp("^([A-Za-z]+)\\.? ([0-9]{1,2}),? ([0-9]{4})" + CLOCK);

function dayOf(year, month, day) {
  year = year > 99 ? year : year < 30 ? 2000 + year : 1900 + year; // as spreadsheets read 29 and 30
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day);
  return at.getUTCFullYear() === year && at.getUTCMonth() === month - 1 && at.getUTCDate() === day ? Math.round(at.getTime() / 86_400_000) : null;
}
const partsOf = (day) => { const d = new Date(day * 86_400_000); return [d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate()]; };
const yearOf = (day) => partsOf(day)[0];
const lastOfMonth = (year, month) => dayOf(month === 12 ? year + 1 : year, month === 12 ? 1 : month + 1, 1) - 1;
export const sayDay = (day) => { const [y, m, d] = partsOf(day); return `${MONTH_NAMES[m - 1]} ${d}, ${y}`; };

export function readDate(text, dayFirst = false) {
  text = text.trim();
  let m;
  if ((m = ISO.exec(text))) return dayOf(+m[1], +m[2], +m[3]);
  if ((m = NUMERIC.exec(text))) return dayFirst ? dayOf(+m[4], +m[3], +m[1]) : dayOf(+m[4], +m[1], +m[3]);
  if ((m = DAY_THEN_MONTH.exec(text)) && SHORT.has(m[2].toLowerCase())) return dayOf(+m[3], SHORT.get(m[2].toLowerCase()), +m[1]);
  if ((m = MONTH_THEN_DAY.exec(text)) && SHORT.has(m[1].toLowerCase())) return dayOf(+m[3], SHORT.get(m[1].toLowerCase()), +m[2]);
  return null;
}

// ── Words and signs ────────────────────────────────────────────────────────────────────────────────────────────────

const HIDDEN = /[\u00ad\u200b-\u200d\u2060\ufe00-\ufe0f\ufeff]/g; // take no room and change nothing that a reader sees
const UNSEEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2061-\u206f\u{e0000}-\u{e01ef}]/gu; // orders to a machine or a screen
export const clean = (text) => text.replace(/\r\n?/g, "\n").replace(HIDDEN, "");

const W = "\\p{L}\\p{N}_", LETTER = "\\p{L}\\p{N}";
const TOKEN = new RegExp(`"[^"\\n]*"|[-+]?[$€£¥₹]?[0-9]+(?:,[0-9]{2,3})*(?:\\.[0-9]+)?%?(?![${W}])|[${LETTER}](?:[${W}'&./#-]*[${W}])?\\.?|\\S`, "gu");
const lower = (text) => text.toLowerCase().replace(/\.+$/, "") || ".";

export function tokensOf(text) {
  return [...same(text).matchAll(TOKEN)].map((m) => ({ text: m[0], low: lower(m[0]), start: m.index, end: m.index + m[0].length })).filter((t) => t.text !== "*" && t.text !== "_");
}
/** The words and figures of a name or a cell, whatever signs stand between them: `INTL-WIRE/4471` is intl, wire, 4471. */
const wordsOf = (text) => text.normalize("NFKC").toLowerCase().match(/[\p{L}\p{Nl}\p{No}]+|[0-9]+/gu) ?? [];
const JOIN = "\u0000";
const key = (words) => words.join(JOIN);
const within = (run, words) => { for (let i = 0; i + run.length <= words.length; i++) if (run.every((w, k) => words[i + k] === w)) return i; return -1; };
const plain = (text) => text.toLowerCase().split(/\s+/).filter(Boolean).join(" ");
const unbracketed = (name) => name.replace(/\s*[(\[][^)\]]*[)\]]\s*$/, "");

// ── The table ──────────────────────────────────────────────────────────────────────────────────────────────────────

/** Lines of a CSV file, as Python's csv module cuts them. Null when its quotation marks do not fit. */
function cut(text, mark) {
  const lines = [];
  let line = [], cell = "", state = "start"; // start of a cell, open (without marks), quoted, after (the closing mark)
  const endCell = () => { line.push(cell); cell = ""; state = "start"; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (state === "quoted") {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') { cell += '"'; i++; } else state = "after";
      if (cell.length > 131_072) return null;
    } else if (c === mark) endCell();
    else if (c === "\n") { if (line.length || state !== "start") endCell(); lines.push(line); line = []; }
    else if (state === "after") return null;
    else if (c === '"' && state === "start") state = "quoted";
    else { cell += c; state = "open"; }
  }
  if (state === "quoted") return null;
  if (line.length || state !== "start") { endCell(); lines.push(line); }
  return lines;
}

/** The lines of the file in cells, by the sign that cuts most lines into the same number of cells. */
function cutBest(text) {
  let best = { times: 0, width: 0, lines: [] }, fault = false;
  for (const mark of [",", ";", "\t", "|"]) {
    const all = cut(text, mark);
    if (!all) { fault = true; continue; }
    const lines = all.map((line, i) => [i + 1, line]).filter(([, line]) => line.some((c) => c.trim())), [width, times] = usual(lines);
    if (width > 1 && (times > best.times || (times === best.times && width > best.width))) best = { times, width, lines };
  }
  if (fault && !best.lines.length) throw new CannotRead("A quotation mark in the table is never closed, or something follows it that should not.");
  return best.lines.length ? best.lines : text.split("\n").map((line, i) => [i + 1, [line]]).filter(([, [line]]) => line.trim());
}
function usual(lines) {
  const sizes = new Map();
  for (const [, line] of lines) sizes.set(line.length, (sizes.get(line.length) ?? 0) + 1);
  let width = 0, times = 0;
  for (const [size, n] of sizes) if (n > times) [width, times] = [size, n];
  return [width, times];
}

const CODES = { usd: "$", eur: "€", gbp: "£", jpy: "¥", cny: "¥", inr: "₹" };
for (const c of "chf cad aud nzd sek nok dkk pln czk huf ron try zar brl mxn sgd hkd krw thb idr php myr aed sar ils ngn kes egp".split(" ")) CODES[c] = c.toUpperCase();
const SUM = /^(?:(?:grand |sub[- ]?)?totals?|sums?|(?:opening|closing|beginning|ending|starting|previous|final) balance|balance (?:brought|carried) forward)\s*:?$/i;
const isDate = (c) => readDate(c) !== null || readDate(c, true) !== null;

export function readTable(text, { dayFirst = null, comma: decimalComma = null, empty = [], notRows = [], rows: areRows = [] } = {}) {
  if (text.length > MAX_TABLE) throw new CannotRead("The table is too large.");
  text = clean(text);
  const lines = cutBest(text.replace(UNSEEN, " ")), [width] = usual(lines);
  const shown = (line) => line.map((c) => c.trim()).filter(Boolean).join(" ").slice(0, 120);
  let start = lines.findIndex(([, line]) => line.length === width && line.filter((c) => c.trim()).length * 2 > width);
  if (start < 0) start = lines.length;
  if (lines.length < start + 2) throw new CannotRead("I found no table: there must be a line with the names of the columns, and rows below it.");
  const columns = lines[start][1].map((c, i) => c.trim() || `Column ${i + 1}`);
  const twice = columns.find((c) => columns.filter((o) => plain(o) === plain(c)).length > 1);
  if (twice) throw new CannotRead(`Two columns are called "${twice}". Give each its own name.`);
  const record = columns.find((c) => readDate(c) !== null || (readNumber(c) && !/^(?:19|20)[0-9]{2}$/.test(c)));
  if (record !== undefined) throw new CannotRead(`The first line of the table holds "${record}", which looks like a record and not like the name of a column. Put a line with names above it.`);
  const notes = lines.slice(0, start).map(([n, line]) => `Line ${n} stands above the table: "${shown(line)}".`), nothing = new Set(empty.map(plain)), body = [], faults = [], below = lines.slice(start + 1);
  const dated = below.some(([, line]) => line.length === width && line.some(isDate));
  for (const [n, line] of below) {
    const fitsWell = line.length === width, isSum = line.some((c) => SUM.test(c.trim()));
    if (notRows.includes(n)) {
      if (dated ? line.some(isDate) : fitsWell && !isSum) faults.push(`Line ${n} looks like a record, so it cannot be left out: "${shown(line)}".`);
      notes.push(`Line ${n} is said to be no record: "${shown(line)}".`);
    } else if (!fitsWell) faults.push(`Line ${n} has ${line.length} cells and the table has ${width}: "${shown(line)}". Repair it (a number such as 90,000.00 needs quotation marks), or say in the words that it is no record: "Not rows: ${n}".`);
    else if (isSum && !areRows.includes(n)) faults.push(`Line ${n} looks like a sum and not like a record: "${shown(line)}". Say in the words what it is: "Not rows: ${n}" or "Rows: ${n}".`);
    else body.push([n, line.map((c) => (nothing.has(plain(c)) ? "" : c.trim()))]);
  }
  if (faults.length) throw new CannotRead([...faults.slice(0, 8), ...(faults.length > 8 ? [`And ${faults.length - 8} more lines.`] : [])].join("\n"));
  if (!body.length) throw new CannotRead("The table has no rows.");
  const semicolons = text.split("\n")[lines[start][0] - 1]?.includes(";") ?? false;
  const read = columns.map((_, i) => readColumn(body.map(([, cells]) => cells[i]), dayFirst, decimalComma, semicolons));
  read.forEach((column, i) => {
    const old = column.kind === "date" ? body.map(([, cells]) => (/[0-9]{4}/.test(cells[i]) ? null : /[-/. ]([3-9][0-9])(?:[T ]|$)/.exec(cells[i]))).find(Boolean) : null;
    if (old) notes.push(`In ${columns[i]}, a year such as ${old[1]} was read as 19${old[1]}.`);
  });
  const rows = body.map(([number, cells], k) => ({ number, cells, values: read.map((c) => c.values[k]) }));
  const texts = columns.map((_, i) => new Map([...new Set(rows.map((r) => r.cells[i]).filter(Boolean))].map((t) => [t, wordsOf(t)])));
  const looks = read.map((c) => (c.kind === "number" ? { places: Math.max(0, ...unique(c.values.map((v) => v?.places ?? 0))), unit: c.values.find((v) => v?.unit)?.unit ?? "" } : { places: 0, unit: "" }));
  const whole = columns.map((c) => key(wordsOf(c))), short = columns.map((c) => key(wordsOf(unbracketed(c)))), names = [...whole, ...short];
  const called = whole.map((w, i) => unique([w, ...(names.filter((x) => x === short[i]).length === 1 + (short[i] === w ? 1 : 0) ? [short[i]] : [])]).filter(Boolean).map((x) => x.split(JOIN)));
  const coded = read.findIndex((c, i) => c.kind === "text" && texts[i].size && [...texts[i].keys()].every((t) => Object.hasOwn(CODES, t.toLowerCase())));
  const money = new Map(coded < 0 ? [] : rows.map((r) => [r.number, r.cells[coded].toUpperCase()]));
  return { columns, kinds: read.map((c) => c.kind), rows, notes, unclear: read.map((c) => c.question), texts, looks, called, money, currencies: unique([...money.values()]) };
}
const unique = (list) => [...new Set(list)];
const columnNamed = (table, name) => table.columns.findIndex((c) => plain(c) === plain(name));

function readColumn(cells, dayFirst, decimalComma, semicolons) {
  const given = cells.filter(Boolean);
  if (given.length && given.every((c) => readDate(c) !== null || readDate(c, true) !== null)) {
    const pairs = given.map((c) => NUMERIC.exec(c)).filter(Boolean).map((m) => [+m[1], +m[3], m[0]]);
    const dayLeads = pairs.some(([a]) => a > 12), monthLeads = pairs.some(([, b]) => b > 12), doubtful = pairs.find(([a, b]) => a !== b)?.[2];
    if (!(dayLeads && monthLeads)) {
      let question = "";
      if (doubtful && !dayLeads && !monthLeads && dayFirst === null) question = `Does "${doubtful}" mean ${sayDay(readDate(doubtful))} or ${sayDay(readDate(doubtful, true))}? Say it in the words: "Dates: month first" or "Dates: day first".`;
      const first = dayLeads || (dayFirst === true && !monthLeads);
      return { kind: "date", question, values: cells.map((c) => (c ? readDate(c, first) : null)) };
    }
  }
  const ways = [false, true].map((way) => cells.map((c) => (c ? readNumber(c, way) : null)));
  const good = ways.map((numbers) => cells.every((c, i) => !c || numbers[i]) && unique(numbers.filter((n) => n?.unit).map((n) => n.unit)).length <= 1);
  if (good[0] || good[1]) {
    const differ = (a, b) => (a === null) !== (b === null) || (a !== null && (a.value.cmp(b.value) !== 0 || a.places !== b.places || a.unit !== b.unit));
    const two = decimalComma === null && semicolons && good[0] && good[1] ? cells.find((_, i) => differ(ways[0][i], ways[1][i])) ?? "" : "";
    return { kind: "number", question: two ? `Is the comma or the point in "${two}" the decimal one? Say it in the words: "Numbers: decimal comma" or "Numbers: decimal point".` : "", values: good[1] && (decimalComma || !good[0]) ? ways[1] : ways[0] };
  }
  return { kind: "text", question: "", values: cells.map((c) => c || null) };
}

// ── The words a report defines ─────────────────────────────────────────────────────────────────────────────────────

const LINKS = new Set("at to from in by for via through with into against per near".split(" "));
const VERBS = new Set("made recorded listed entered booked posted placed sent received paid charged credited debited deposited withdrawn transferred issued drawn started ended finished opened closed created filed reported written ordered shipped delivered sold bought held run done logged measured taken".split(" "));
const ALWAYS = ["made", "recorded", "listed"];
const NAME = /^[\p{L}]+(?:['-][\p{L}]+)*(?: [\p{L}]+(?:['-][\p{L}]+)*){0,3}$/u;
const HOW = [["does not begin with", "begins", false], ["begins with", "begins", true], ["does not end with", "ends", false], ["ends with", "ends", true], ["does not contain", "contains", false], ["contains", "contains", true], ["is not", "is", false], ["is", "is", true]];
const THAN = { "=": (c) => c === 0, over: (c) => c > 0, under: (c) => c < 0, "at least": (c) => c >= 0, "at most": (c) => c <= 0 };
const quotedIn = (text) => [...text.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
/** Whether a row meets all conditions. Null means that the row does not say, and never counts as no. */
function meets(tests, row) {
  let known = true;
  for (const test of tests) { const found = test(row); if (found === false) return false; if (found === null) known = null; }
  return known;
}
const holds = (word, row) => meets(word.tests, row);
const ODD_ONES = { people: "person", men: "man", women: "woman", children: "child", mice: "mouse", feet: "foot", teeth: "tooth", geese: "goose" };
const escaped = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function singular(name) {
  const at = name.lastIndexOf(" "), head = name.slice(0, Math.max(at, 0));
  let last = name.slice(at + 1);
  if (Object.hasOwn(ODD_ONES, last)) return `${head} ${ODD_ONES[last]}`.trim();
  for (const [pattern, less, end] of [[/.{2}ies$/, 3, "y"], [/(?:ss|sh|ch|x|z)es$/, 2, ""], [/[^s]s$/, 1, ""]]) if (pattern.test(last)) { last = last.slice(0, -less) + end; break; }
  return `${head} ${last}`.trim();
}

/** `6`, `48 to 50` or `6, 48 to 50 and 52`: numbers of lines. */
function linesNamed(text) {
  const found = [];
  for (const part of text.replace(/^\s*(?:lines?|rows?)\b/i, "").split(/,| and /)) {
    const m = /^([0-9]{1,7})(?: (?:to|-) ([0-9]{1,7}))?$/.exec(part.trim());
    if (!m) return null;
    for (let n = +m[1]; n <= Math.min(+(m[2] ?? m[1]), +m[1] + 10_000); n++) found.push(n);
  }
  return found;
}

function settings(lines) {
  const made = { dayFirst: null, comma: null, empty: [], notRows: [], rows: [] };
  for (const raw of lines) {
    const line = same(raw), at = line.indexOf(":"), name = plain(at < 0 ? line : line.slice(0, at)), rest = at < 0 ? "" : line.slice(at + 1);
    const m = /\b(day|month) first\b/i.exec(rest), d = /\bdecimal (comma|point)\b/i.exec(rest);
    if (name === "dates" && m) made.dayFirst = m[1].toLowerCase() === "day";
    else if (name === "numbers" && d) made.comma = d[1].toLowerCase() === "comma";
    else if (name === "empty") {
      if (!/^\s*"[^"0-9]{1,12}"(?:(?:\s*,\s*|\s+or\s+|\s+and\s+)"[^"0-9]{1,12}")*\s*$/.test(rest)) throw new CannotRead(`I cannot read "${raw.trim()}". Name what stands for an empty cell, without figures. Write for example: Empty: "N/A", "-"`);
      made.empty = quotedIn(rest);
    } else if (name === "not rows" || name === "rows") {
      const numbers = linesNamed(rest);
      if (!numbers) throw new CannotRead(`I cannot read "${raw.trim()}". Write for example: Not rows: 52`);
      made[name === "rows" ? "rows" : "notRows"] = numbers;
    }
  }
  return made;
}

export function readWords(lines, table) {
  const made = [], dates = table.kinds.flatMap((k, i) => (k === "date" ? [i] : []));
  let when = dates.length === 1 ? dates[0] : null, covers = null, currency = "";
  const faults = [];
  for (const raw of lines) try {
    const line = same(raw), at = line.indexOf(":"), name = plain(at < 0 ? line : line.slice(0, at)), rest = at < 0 ? "" : line.slice(at + 1);
    const clauses = [...rest.matchAll(/(?:[^",;]|"[^"]*"|(?<=[0-9]),(?=[0-9]{3}))+/g)].map((m) => m[0].trim()).filter(Boolean);
    if (at < 0 || !clauses.length) throw new CannotRead(`I cannot read this definition: "${raw.trim()}". Write a name, a colon, and what it means.`);
    if (name === "currency") {
      currency = rest.trim();
      if (!["$", "€", "£", "¥", "₹"].includes(currency)) throw new CannotRead(`"${currency}" is not a currency sign I know. Write for example: Currency: $`);
    } else if (name === "covers") {
      const ends = rest.split(/ (?:to|through) /).map((x) => readDate(x));
      if (ends.length !== 2 || ends[0] === null || ends[1] === null || ends[0] > ends[1]) throw new CannotRead(`I cannot read "${raw.trim()}". Write for example: Covers: February 1, 2025 to April 30, 2025`);
      covers = ends;
    } else if (name === "dates") {
      for (const clause of clauses) if (!["month first", "day first"].includes(plain(clause))) {
        when = columnNamed(table, clause);
        if (when < 0 || table.kinds[when] !== "date") { when = null; throw new CannotRead(`"${clause}" is not a column of dates.`); }
      }
    } else if (name === "numbers") {
      if (clauses.length !== 1 || !["decimal comma", "decimal point"].includes(plain(clauses[0]))) throw new CannotRead(`I cannot read "${raw.trim()}". Write: Numbers: decimal comma`);
    } else if (!["empty", "rows", "not rows"].includes(name)) {
      let word = named(name, raw.trim());
      for (const clause of clauses) word = withClause(word, clause, table);
      if (made.some((w) => [w.name, w.one].some((n) => n === word.name || n === word.one))) throw new CannotRead(`"${word.name}" is defined twice.`);
      made.push(word);
    }
  } catch (fault) { if (!(fault instanceof CannotRead)) throw fault; faults.push(fault.message); }
  if (faults.length) throw new CannotRead(faults.join("\n"));
  const numbers = table.kinds.flatMap((k, i) => (k === "number" ? [i] : []));
  const every = { name: "rows", one: "row", line: "", tests: [], amount: numbers.length === 1 ? numbers[0] : null, sign: 1, links: [], verbs: new Set(ALWAYS), about: [], seeks: [] };
  const stated = unique(table.currencies.filter(Boolean).map((c) => CODES[c.toLowerCase()]));
  if (currency && stated.length && (stated.length > 1 || stated[0] !== currency)) throw new CannotRead(`The words say ${currency}, and the table says ${table.currencies.filter(Boolean).sort().join(" and ")}.`);
  if (covers && when !== null) {
    const outside = table.rows.find((r) => r.values[when] !== null && (r.values[when] < covers[0] || r.values[when] > covers[1]));
    if (outside) throw new CannotRead(`The table is said to cover ${sayDay(covers[0])} to ${sayDay(covers[1])}, but row ${outside.number} is from ${sayDay(outside.values[when])}.`);
  }
  return { every, names: [...made, every], when, covers, currency };
}

function named(name, line) {
  const m = /^(.+?) \((?:one: )?(.+)\)$/.exec(name);
  const [many, one] = m ? [m[1], m[2]] : [name, singular(name)];
  for (const text of [many, one]) {
    const taken = text.split(" ").find((w) => RESERVED.has(w));
    if (!NAME.test(text) || taken || text === "row" || text === "rows") throw new CannotRead(`"${text}" cannot be a name${taken ? `: "${taken}" has a meaning of its own.` : ". Use one to four ordinary words, such as: cash deposits."}`);
  }
  const a = many.split(" "), b = one.split(" ");
  const last = a.at(-1), single = b.at(-1), alike = last === single || ODD_ONES[last] === single || (last.slice(0, 3) === single.slice(0, 3) && Math.abs(last.length - single.length) < 4);
  if (a.slice(0, -1).join(" ") !== b.slice(0, -1).join(" ") || !alike) throw new CannotRead(`"${one}" does not look like one of the "${many}".`);
  return { name: many, one, line, tests: [], amount: null, sign: 1, links: [], verbs: new Set(ALWAYS), about: [], seeks: [] };
}

function columnAtStart(text, table) {
  let bare = text;
  if (text.startsWith('"')) bare = bare.replace('"', " ").replace('"', " ");
  bare = bare.split(/\s+/).filter(Boolean).join(" ");
  const fits = table.columns.flatMap((c, i) => unique([plain(c), plain(unbracketed(c))]).filter(Boolean).map((name) => [name.length, i, name])).filter(([, , c]) => new RegExp(`^${escaped(c)}(?![${W}])`, "u").test(bare.toLowerCase()));
  if (!fits.length) throw new CannotRead(`I find no column at the start of "${text}". The columns are: ${table.columns.join(", ")}.`);
  const [size, index] = fits.reduce((a, b) => (b[0] > a[0] || (b[0] === a[0] && b[1] > a[1]) ? b : a));
  return [index, bare.slice(size).trim()];
}

function withClause(word, clause, table) {
  const low = plain(clause);
  if (low === "any row") return word;
  let m;
  if ((m = /^amount in (minus )?(.+)$/i.exec(clause))) {
    const [index, rest] = columnAtStart(m[2], table);
    if (rest || table.kinds[index] !== "number") throw new CannotRead(`"${clause}": the amount must be in a column of numbers.${whyNoNumbers(table, index)}`);
    return { ...word, amount: index, sign: m[1] ? -1 : 1 };
  }
  if ((m = /^verbs? ((?:"[a-z]+"(?: or )?)+)$/.exec(low))) {
    const verbs = quotedIn(m[1]), odd = verbs.filter((v) => !VERBS.has(v)).sort()[0];
    if (odd) throw new CannotRead(`"${odd}" is not a verb I take. The verbs are: ${[...VERBS].sort().join(", ")}.`);
    return { ...word, verbs: new Set([...word.verbs, ...verbs]) };
  }
  if ((m = /^"([^"]+)" (in|is) (.+)$/i.exec(clause))) {
    const [index, rest] = columnAtStart(m[3], table);
    if (rest || !LINKS.has(plain(m[1]))) throw new CannotRead(`I cannot read "${clause}". Write for example: "at" in Description. The linking words are: ${[...LINKS].sort().join(", ")}.`);
    return { ...word, links: [...word.links, [plain(m[1]), index, m[2].toLowerCase()]] };
  }
  const [index, rest] = columnAtStart(clause, table);
  const quoted = quotedIn(rest).map(wordsOf), shape = plain(rest.replace(/"[^"]*"/g, '""'));
  const and = (test) => ({ ...word, about: [...word.about, index], tests: [...word.tests, test] });
  if (shape === "is empty") return and((r) => r.cells[index] === "");
  if (shape === "is not empty") return and((r) => r.cells[index] !== "");
  for (const [phrase, how, yes] of HOW) if (quoted.every((x) => x.length) && new RegExp(`^${phrase} ""(?: or "")*$`).test(shape)) return { ...and(textTest(index, how, quoted, yes)), seeks: [...word.seeks, ...(yes ? quoted.map((x) => [index, x]) : [])] };
  if ((m = /^is(?: (over|under|at least|at most))? (\S+)$/.exec(shape)) && table.kinds[index] === "number") {
    const number = readNumber(m[2]), than = THAN[m[1] ?? "="];
    if (number && table.unclear[index]) throw new CannotRead(table.unclear[index]);
    if (number) return and((r) => (r.values[index] === null ? null : than(r.values[index].value.cmp(number.value))));
  }
  throw new CannotRead(`I cannot read "${clause}". Write for example: Description begins with "CASH DEPOSIT".`);
}

function textTest(index, how, runs, yes = true) {
  const known = new Map();
  const equal = (a, b) => a.length === b.length && a.every((w, i) => w === b[i]);
  const fits = (words) => runs.some((r) => (how === "contains" ? within(r, words) >= 0 : how === "is" ? equal(words, r) : how === "begins" ? equal(words.slice(0, r.length), r) : equal(words.slice(-r.length), r)));
  return (row) => {
    const cell = row.cells[index];
    if (!known.has(cell)) known.set(cell, fits(wordsOf(cell)));
    return known.get(cell) === yes;
  };
}

function whyNoNumbers(table, index) {
  const odd = table.rows.find((r) => r.cells[index] && !readNumber(r.cells[index]));
  return odd ? ` ${table.columns[index]} holds "${odd.cells[index]}" in row ${odd.number}.` : "";
}

// ── What a sentence says ───────────────────────────────────────────────────────────────────────────────────────────

const HUNDRED = q(100);
function fits(said, actual, derived = false) {
  if (said.op === "about") return said.num.value.minus(actual).abs().times(HUNDRED).cmp(actual.abs()) <= 0;
  return THAN[said.op]((derived && said.op === "=" ? rounded(actual, said.num.places) : actual).cmp(said.num.value));
}
const told = (said) => (said.op === "=" ? "" : said.op + " ") + say(said.num.value, said.num.places, said.num.unit);
const check = (what, said, found, ok) => ({ what, said, found, ok });
const comma = (n) => n.toLocaleString("en-US");

class World {
  constructor(table, words) {
    Object.assign(this, { table, words, frame: null, cells: new Map() });
    const days = words.when === null ? [] : table.rows.map((r) => r.values[words.when]).filter((d) => d !== null);
    this.covers = words.covers ?? (days.length ? [days.reduce((a, b) => Math.min(a, b)), days.reduce((a, b) => Math.max(a, b))] : null);
  }
  cellsOf(word, column) {
    const k = word.name + JOIN + column;
    if (!this.cells.has(k)) this.cells.set(k, new Set(this.table.rows.filter((r) => r.cells[column] && holds(word, r) === true).map((r) => key(this.table.texts[column].get(r.cells[column])))));
    return this.cells.get(k);
  }
  /** The rows of a set. When a row does not say whether it belongs to it, nobody can count them. */
  rows(s, ...more) {
    const tests = [...s.word.tests, ...s.tests, ...more, ...(this.frame ? [this.inTime(this.frame)] : [])], found = [];
    for (const r of this.table.rows) {
      const known = meets(tests, r);
      if (known === null) {
        const gaps = this.table.columns.filter((_, i) => r.values[i] === null && this.table.kinds[i] !== "text");
        throw new CannotShow(gaps.length ? `Row ${r.number} has no ${gaps.slice(0, 3).join(" and no ")}, so nobody can say whether it belongs to "${s.label}".` : `Row ${r.number} is in another currency, so it cannot be compared for "${s.label}".`);
      }
      if (known) found.push(r);
    }
    return found;
  }
  inTime([first, last], column = null) {
    return (row) => { const day = this.day(row, column); return day === null ? null : (first === null || day >= first) && (last === null || day <= last); };
  }
  dayOf(row) { const day = this.day(row); if (day === null) throw new CannotShow(`Row ${row.number} has no date.`); return day; }
  day(row, column = null) {
    const i = column ?? this.words.when;
    if (i === null) {
      const several = this.table.columns.filter((_, k) => this.table.kinds[k] === "date");
      throw new CannotShow(several.length ? `Which dates are meant? Say it in the words, for example "Dates: ${several[0]}".` : "The table has no column of dates.");
    }
    if (this.table.unclear[i]) throw new CannotShow(this.table.unclear[i]);
    return row.values[i];
  }
  amounts(s, rows) {
    if (s.word.amount === null) throw new CannotShow(`Which column says how much? Say it in the words: "${s.word.name}: ..., amount in ...".`);
    const codes = unique(rows.map((r) => this.table.money.get(r.number) ?? "")).sort();
    if (codes.length > 1) throw new CannotShow(`These rows are in ${codes.slice(0, 4).map((c) => c || "no currency").join(" and ")}, so they cannot be added up or compared.`);
    return this.numbers(s.word.amount, rows, s.word.sign);
  }
  numbers(column, rows, sign = 1) {
    if (this.table.unclear[column]) throw new CannotShow(this.table.unclear[column]);
    const gap = rows.find((r) => r.values[column] === null);
    if (gap) throw new CannotShow(`Row ${gap.number} has no ${this.table.columns[column]}.`);
    return rows.map((r) => (sign < 0 ? ZERO.minus(r.values[column].value) : r.values[column].value));
  }
  unit(column) {
    const { places, unit } = this.table.looks[column], name = this.table.columns[column];
    const code = wordsOf(name).find((x) => Object.hasOwn(CODES, x)), sign = [...name].find((c) => "$€£¥₹".includes(c)), stated = unique(this.table.currencies.filter(Boolean).map((c) => CODES[c.toLowerCase()]));
    const isMoney = places === 2 || this.words.names.slice(0, -1).some((w) => w.amount === column);
    return unit || (code ? CODES[code] : "") || sign || (isMoney ? (stated.length === 1 ? stated[0] : this.words.currency) : "");
  }
  unitProblem(said, column) {
    if (said.of !== undefined && said.of !== column) return `This is not a number of ${this.table.columns[said.of]}.`;
    const sign = said.num.unit, unit = column === null ? "" : this.unit(column);
    if (!sign || sign === unit || (column !== null && this.table.currencies.length > 1)) return ""; // where every row has its own currency, the condition on the row looks at it
    if (sign === "%") return "The table does not give this in percent.";
    if (unit) return `The sentence says ${sign} and the table says ${unit}.`;
    return column !== null && !this.words.currency ? `The table does not say in which currency this is. Say it in the words: "Currency: ${sign}".` : `The table does not give this in ${sign}.`;
  }
  show(value, column, derived = false) {
    const places = column === null ? 0 : this.table.looks[column].places;
    return say(derived ? rounded(value, Math.max(places, 2)) : value, places, column === null ? "" : this.unit(column));
  }
  compare(what, said, actual, column = null, derived = false) {
    const problem = this.unitProblem(said, column);
    if (problem) throw new CannotShow(problem);
    return check(what, told(said), this.show(actual, column, derived), fits(said, actual, derived));
  }
}

const countOf = (rows, s, said) => check(`number of ${s.label}`, told(said), comma(rows.length), fits(said, q(rows.length)));
const totalOf = (w, rows, s, said) => w.compare(`total of ${s.label}`, said, sum(w.amounts(s, rows)), s.word.amount);
const toldOf = (rows, s) => (rows.length ? [[rows, new Set([...s.word.about, ...s.about])]] : []); // some rows, and the columns by which the sentence chose them
const reading = (rows, checks, by = null) => ({ checks: [...(rows.length ? [] : [check("rows it speaks of", "some", "none", false)]), ...checks.filter(Boolean)], rows, told: by ? toldOf(rows, by) : [] });
const everyRow = (w) => ({ word: w.words.every, label: "all rows", tests: [], shape: [], about: [] });

// ── Slots: what may stand in a form ────────────────────────────────────────────────────────────────────────────────

const ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split(" ");
const TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split(" ");
const SPELLED = new Map([...ONES.map((w, n) => [w, n]), ...TENS.map((w, n) => [w, 10 * n + 20]), ...TENS.flatMap((t, n) => ONES.slice(1, 10).map((o, k) => [`${t}-${o}`, 10 * n + 21 + k]))]);
const TIMES = { thousand: 1_000, million: 1_000_000, billion: 1_000_000_000 };
const OPS = [["about", "about"], ["more than", "over"], ["over", "over"], ["above", "over"], ["less than", "under"], ["fewer than", "under"], ["under", "under"], ["below", "under"], ["at least", "at least"], ["at most", "at most"], ["exactly", "="]];
const CHOICES = { middle: "average median", which: "largest smallest longest shortest first last", measure: "total average median highest lowest", way: "amount number", size: "more fewer", turn: "rose fell", rank: "most fewest", edge: "highest lowest", sum: "total average" };
const YEAR = /^(?:19|20)[0-9]{2}$/;
const JOINTS = new Set("& - / ' . , + @ # : ( )".split(" "));
const UNEVEN = "Give every part of the list the same conditions, or write several sentences.";

class Slots {
  constructor(world, text, tokens) { Object.assign(this, { w: world, text, t: tokens, low: tokens.map((t) => t.low), far: 0, hint: "" }); }
  reached(i, hint = "") { if (i > this.far || (i === this.far && hint && !this.hint)) { this.far = i; this.hint = hint; } }
  isAt(i, ...phrases) {
    for (const phrase of phrases) { const words = phrase.split(" "); if (words.every((w, k) => this.low[i + k] === w)) return i + words.length; }
    return null;
  }
  /** Every stretch of words that begins here. Between the words may stand signs that names have, as in "Cobb & Sons" or "Wait (min)". */
  *runs(i) {
    const got = [];
    let inside = 0;
    for (let j = i; j < this.t.length; j++) {
      const sign = this.t[j].text, words = wordsOf(sign);
      inside += (sign === "(" ? 1 : 0) - (sign === ")" ? 1 : 0);
      if (inside < 0 || (!words.length && (j === i || !JOINTS.has(sign)))) return;
      got.push(...words);
      if (!inside && (words.length || sign === ")")) yield [[...got], j + 1];
    }
  }
  runAt(i, name) {
    for (const [run, j] of this.runs(i)) {
      if (run.some((x, k) => x !== name[k])) return null;
      if (run.length === name.length) return j;
    }
    return null;
  }
  asWritten(i, j) { return j > i ? this.text.slice(this.t[i].start, this.t[j - 1].end).replace(/\.+$/, "") : ""; }
  *choice(i, kind) { if (CHOICES[kind].split(" ").includes(this.low[i])) yield [this.low[i], i + 1]; }

  op(i) { for (const [phrase, op] of OPS) { const j = this.isAt(i, phrase); if (j !== null) return [op, j]; } return ["=", i]; }
  *bare(i) {
    const token = this.t[i];
    const number = token && /^[-+$€£¥₹0-9]/.test(token.text) ? readNumber(token.text.replace(/\.+$/, "")) : null;
    if (!number) return;
    const times = Object.hasOwn(TIMES, this.low[i + 1] ?? "") ? TIMES[this.low[i + 1]] : 0;
    yield times ? [{ value: number.value.times(q(times)), places: 0, unit: number.unit }, i + 2] : [number, i + 1];
  }
  *num(i) {
    const [op, j] = this.op(i);
    for (const [num, k] of this.bare(j)) {
      yield [{ num, op }, k];
      for (const [index, names] of this.w.table.called.entries()) {
        if (this.w.table.kinds[index] !== "number") continue;
        const ends = names.flatMap((name) => name.map((_, size) => this.runAt(k, name.slice(0, size + 1)))).filter((e) => e !== null);
        for (const end of unique(ends).sort((a, b) => a - b)) yield [{ num, op, of: index }, end];
      }
    }
  }
  *cmp(i) { if (this.op(i)[1] > i) yield* this.num(i); }
  *count(i) {
    const [op, j] = this.op(i);
    if (SPELLED.has(this.low[j])) yield [{ num: { value: q(SPELLED.get(this.low[j])), places: 0, unit: "" }, op }, j + 1];
    for (const [num, k] of this.bare(j)) if (!num.unit && !num.places && num.value.n >= 0n) yield [{ num, op }, k];
  }
  *pct(i) {
    const [op, j] = this.op(i);
    for (const [num, k] of this.bare(j)) {
      if (num.unit === "%") yield [{ num, op }, k];
      else if (!num.unit && this.isAt(k, "percent") !== null) yield [{ num: { ...num, unit: "%" }, op }, k + 1];
    }
  }

  *when(i) {
    for (const [[month, day, year], j] of this.dateAt(i)) {
      const y = year ?? this.onlyYear(), made = y === null ? null : dayOf(y, month, day);
      if (made !== null) yield [made, j];
    }
  }
  *dateAt(i) {
    const low = [0, 1, 2, 3, 4].map((k) => this.low[i + k] ?? "");
    const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(low[0]);
    if (m) yield [[+m[2], +m[3], +m[1]], i + 1];
    for (const [month, day, withComma] of [[low[0], low[1], true], [low[1], low[0], false]]) {
      if (!MONTHS.has(month) || !/^[0-9]{1,2}$/.test(day)) continue;
      const at = withComma ? (low[2] === "," && /^[0-9]{4}$/.test(low[3]) ? 3 : null) : /^[0-9]{4}$/.test(low[2]) ? 2 : null;
      yield [[MONTHS.get(month), +day, at === null ? null : +low[at]], i + (at === null ? 2 : at + 1)];
    }
  }
  onlyYear() {
    const i = this.w.words.when;
    if (i === null || this.w.table.unclear[i]) return null;
    this.w.years ??= unique(this.w.table.rows.map((r) => r.values[i]).filter((d) => d !== null).map(yearOf));
    return this.w.years.length === 1 ? this.w.years[0] : null;
  }
  *period(i) {
    const c = this.w.covers;
    for (const [[a, b], j] of this.spans(i)) {
      if (!c || ((a === null || (c[0] <= a && a <= c[1] + 1)) && (b === null || (c[0] - 1 <= b && b <= c[1])))) {
        if (a === null || b === null || a <= b) yield [[a, b, this.asWritten(i, j)], j];
      } else {
        const known = `${sayDay(c[0])} to ${sayDay(c[1])}`, first = Math.max(a ?? c[0], c[0]), last = Math.min(b ?? c[1], c[1]);
        this.reached(j, `"${this.asWritten(i, j)}" reaches beyond the table. ` + (this.w.words.covers ? `It covers ${known}.` : `Its rows are from ${known}. If it covers more, say so in the words: "Covers: ... to ...".`)
          + (first < last ? ` Or write "between ${sayDay(first)} and ${sayDay(last)}".` : ""));
      }
    }
  }
  *spans(i) {
    const edges = { on: (d) => [d, d], before: (d) => [null, d - 1], after: (d) => [d + 1, null], "on or before": (d) => [null, d], "on or after": (d) => [d, null] };
    for (const [phrase, make] of Object.entries(edges)) {
      const j = this.isAt(i, phrase);
      if (j !== null) for (const [d, k] of this.when(j)) yield [make(d), k];
    }
    for (const [opening, middle] of [["between", ["and"]], ["from", ["to", "through"]]]) {
      const j = this.isAt(i, opening);
      if (j === null) continue;
      for (const [[month, day, year], k] of this.dateAt(j)) {
        const after = this.isAt(k, ...middle);
        if (after !== null) for (const [last, end] of this.when(after)) { const first = dayOf(year ?? yearOf(last), month, day); if (first !== null) yield [[first, last], end]; }
      }
    }
    const j = this.isAt(i, "in");
    if (j !== null) yield* this.span(j);
  }
  *span(j) {
    if (j < this.t.length) {
      const word = this.low[j], next = this.low[j + 1] ?? "", given = YEAR.test(next);
      if (YEAR.test(word)) yield [[dayOf(+word, 1, 1), dayOf(+word, 12, 31)], j + 1];
      const quarter = /^q([1-4])$/.exec(word), last = MONTHS.get(word) ?? (quarter ? 3 * +quarter[1] : null), year = given ? +next : this.onlyYear();
      if (year !== null && last !== null) yield [[dayOf(year, quarter ? last - 2 : last, 1), lastOfMonth(year, last)], j + (given ? 2 : 1)];
    }
  }

  *col(i) {
    for (const [index, names] of this.w.table.called.entries()) for (const name of names) { const j = this.runAt(i, name); if (j !== null) yield [index, j]; }
  }
  *numcol(i) {
    for (const [index, j] of this.col(i)) {
      if (this.w.table.kinds[index] === "number" && !this.w.table.unclear[index]) yield [index, j];
      else if (this.w.table.unclear[index]) this.reached(j, this.w.table.unclear[index]);
      else this.reached(j, `${this.w.table.columns[index]} is not a column of numbers.${whyNoNumbers(this.w.table, index)}`);
    }
  }
  *value(i, column, how, word = null) {
    const name = this.w.table.columns[column], cells = new Map([...this.w.table.texts[column].values()].map((c) => [key(c), c]));
    const quoted = this.t[i]?.text.startsWith('"') ?? false, longest = Math.max(0, ...unique([...cells.values()].map((c) => c.length)));
    for (const [run, j] of this.runs(i)) {
      if (run.length > longest || (quoted && j > i + 1)) break;
      if (how === "is") { if (cells.has(key(run))) yield [run, j]; continue; }
      const hits = [...cells].map(([k, c]) => [k, c, within(run, c)]).filter(([, , at]) => at >= 0);
      if (!hits.length) continue;
      const mine = word ? this.w.cellsOf(word, column) : new Set(), own = hits.filter(([k]) => mine.has(k)), used = own.length ? own : hits;
      if (unique(used.map(([, c, at]) => goesOn(c.slice(at + run.length)))).length === 1) yield [run, j];
      else this.reached(j, `"${this.asWritten(i, j)}" stands for several: ${used.map(([, c]) => c.join(" ")).sort().slice(0, 3).join(", ")}. Write the whole name, or define a word for them.`);
    }
    this.reached(i, `No ${name} ${how === "is" ? "is" : "contains"} "${this.asWritten(i, Math.min(i + 3, this.t.length))}".`);
  }
  *group(i) {
    for (const [index, kind] of this.w.table.kinds.entries()) {
      if (kind !== "text") continue;
      const cells = new Set([...this.w.table.texts[index].values()].map(key));
      for (const [run, j] of this.runs(i)) if (cells.has(key(run))) for (const name of this.w.table.called[index]) { const end = this.runAt(j, name); if (end !== null) yield [[index, run], end]; }
    }
  }

  *set(i, env, one = null) {
    for (const word of this.w.words.names) for (const [name, single] of [[word.name, false], [word.one, true]]) {
      const j = this.isAt(i, name);
      if (j !== null && (one === null || one === single || word.name === word.one)) yield* this.filters(j, { word, label: this.asWritten(i, j), tests: [], shape: [], about: [] });
    }
  }
  *one(i, env) { yield* this.set(i, env, true); }
  *more(i, env) { for (const [s, j] of this.filters(i, env.s)) if (j > i) yield [s, j]; }
  *verb(i, env) { if (env.s.word.verbs.has(this.low[i])) yield [this.low[i], i + 1]; }
  *so(i, env) {
    yield* this.more(i, env);
    const at = this.isAt(i, "a", "an") ?? i;
    for (const word of this.w.words.names.slice(0, -1)) for (const name of new Set([word.name, word.one])) {
      const j = this.isAt(at, name);
      if (j !== null) yield* this.filters(j, this.with(env.s, (r) => holds(word, r), "is", word.about, i, j));
    }
  }
  *did(i, env, allOfThem = false) {
    const j = this.isAt(i, "was", "were");
    if (j !== null) for (const k of new Set([j, (allOfThem ? this.isAt(j, "all") : null) ?? j])) {
      yield* this.so(k, env);
      for (const [, end] of this.verb(k, env)) yield* this.more(end, env);
    }
    const h = this.isAt(i, "had");
    if (h !== null) for (const [test, column, k] of this.having(h)) yield [this.with(env.s, test, "had", [column], i, k), k];
  }
  *all_did(i, env) { yield* this.did(i, env, true); }
  with(s, test, shape, about, i, j) { return { word: s.word, label: `${s.label} ${this.asWritten(i, j)}`, tests: [...s.tests, test], shape: [...s.shape, shape], about: [...s.about, ...about] }; }
  *filters(i, s) {
    yield [s, i];
    this.reached(i);
    const at = s.shape.length && this.isAt(i, ",") !== null ? i + 1 : i;
    for (const [test, shape, about, j] of this.filter(at, s)) yield* this.filters(j, this.with(s, test, shape, about, at, j));
  }
  *filter(i, s) {
    for (const [period, j] of this.period(i)) yield [this.w.inTime(period), "time", [], j];
    for (const [link, column, how] of s.word.links) {
      const j = this.isAt(i, link);
      if (j !== null) for (const [run, k] of this.value(j, column, how, s.word)) yield [textTest(column, how === "is" ? "is" : "contains", [run]), link, [column], k];
    }
    const inThe = this.isAt(i, "in the");
    if (inThe !== null) for (const [[column, cell], k] of this.group(inThe)) yield [textTest(column, "is", [cell]), `column ${column}`, [column], k];
    const withIt = this.isAt(i, "with", "whose");
    if (withIt !== null) for (const [test, column, k] of this.having(withIt, this.low[i] === "whose")) yield [test, "with", [column], k];
    if (s.word.amount !== null) {
      const of = this.isAt(i, "of");
      for (const [test, k] of this.numbers(of !== null ? this.num(of) : this.cmp(i), s.word.amount, s.word.sign)) yield [test, "amount", [], (of !== null ? this.isAt(k, "each") : null) ?? k];
    }
  }
  *having(i, whose = false) {
    const no = whose ? null : this.isAt(i, "no");
    if (no !== null) for (const [column, k] of this.col(no)) yield [(r) => r.cells[column] === "", column, k];
    if (!whose) {
      const [op, at] = this.op(i);
      for (const [num, k] of this.bare(at)) for (const [column, end] of this.col(k)) if (this.w.table.kinds[column] === "number") for (const [test, j] of this.numbers([[{ num, op }, end]], column)) yield [test, column, j];
    }
    for (const [column, j] of this.col(whose ? i : this.isAt(i, "a", "an") ?? i)) {
      const k = whose ? this.isAt(j, "is", "was") ?? this.t.length : this.isAt(j, "of") ?? j, kind = this.w.table.kinds[column];
      if (kind === "text") for (const [run, end] of this.value(k, column, "is")) yield [textTest(column, "is", [run]), column, end];
      else if (kind === "number") for (const [test, end] of this.numbers(this.num(k), column)) yield [test, column, end];
      else for (const [span, end] of this.spans(k)) yield [this.w.inTime(span, column), column, end];
    }
  }
  *numbers(found, column, sign = 1) {
    const { money, currencies, unclear } = this.w.table;
    for (const [said, end] of found) {
      const problem = unclear[column] || this.w.unitProblem(said, column);
      if (problem) this.reached(end, problem);
      else yield [(r) => (r.values[column] === null || (currencies.length > 1 && (CODES[money.get(r.number).toLowerCase()] ?? null) !== said.num.unit) ? null : fits(said, sign < 0 ? ZERO.minus(r.values[column].value) : r.values[column].value)), end];
    }
  }

  *there(i, env) { for (const [s, j] of this.filters(this.isAt(i, ",") ?? i, env.s ?? { ...everyRow(this.w), label: "row" })) if (j > i + 1) yield [s, j]; }
  *cell(i, env) { yield* this.value(i, env.c, "is"); }
  *month(i) { if (MONTHS.has(this.low[i])) for (const [[a, b], j] of this.span(i)) yield [[a, b, this.asWritten(i, j)], j]; }

  *tally(i) { yield* this.listed(i, (k) => this.counted(k)); }
  *counted(i) {
    for (const [n, j] of this.count(i)) for (const [s, k] of this.set(j)) {
      yield [[n, null, s], k];
      if (this.isAt(k, "totaling") !== null) for (const [x, end] of this.num(k + 1)) yield [[n, x, s], end];
    }
  }
  *items(i, env) {
    const item = function* (k) { for (const [said, j] of this.num(k)) for (const [s, end] of this.filters(j, env.s)) yield [[said, s], end]; }.bind(this);
    yield* this.listed(i, item);
  }
  *parts(i, env) { yield* this.listed(i, (k) => this.part(k, env)); }
  *named_parts(i) {
    for (const [n, j] of this.count(i)) for (const [s, k] of this.set(j)) {
      if (s.shape.length) continue;
      for (const [first, m] of this.partAfter(n, k, { s }, true)) yield* this.even(first, m, (x) => this.part(x, { s }));
    }
  }
  *part(i, env) { for (const [n, j] of this.count(i)) yield* this.partAfter(n, j, env); }
  *partAfter(n, i, env, mustBe = false) {
    const totals = [[null, i], ...(this.isAt(i, "totaling") !== null ? this.num(i + 1) : [])];
    for (const [total, j] of totals) {
      const be = this.isAt(j, "were", "was");
      if (be === null && mustBe) continue;
      for (const [s, end] of this.so(be ?? j, env)) yield [[n, total, s], end];
      for (const [, k] of this.verb(be ?? j, env)) for (const [s, end] of this.more(k, env)) yield [[n, total, s], end];
    }
  }
  *listed(i, item) { for (const [first, j] of item(i)) yield* this.even(first, j, item); }
  *even(first, i, item) { for (const [rest, end] of this.rest(i, item)) if (alike([first, ...rest])) yield [[first, ...rest], end]; else this.reached(end, UNEVEN); }
  *rest(i, item) {
    const last = this.isAt(i, ", and", "and");
    if (last !== null) { for (const [x, k] of item(last)) yield [[x], k]; return; }
    const next = this.isAt(i, ",");
    if (next !== null) for (const [x, k] of item(next)) for (const [rest, end] of this.rest(k, item)) yield [[x, ...rest], end];
  }
}
const digit = (text) => /[0-9]/.test(text ?? "");
const goesOn = (rest) => (!rest.length || digit(rest[0]) || (rest.length > 1 && digit(rest[1]) && [...rest[0]].length <= 4) ? "" : rest[0]);
const alike = (items) => unique(items.map((item) => key(item.at(-1).shape) + JOIN + (item[1] === null))).length === 1;

// ── The language: the same forms as in judge.py, in the same order ─────────────────────────────────────────────────

const EXAMPLES = [
  "There were 20 cash deposits totaling $152,450.",
  "There were 20 cash deposits totaling $152,450, five outgoing wires totaling $91,000 and three checks totaling $4,440.",
  "There were no cash deposits after April 9, 2025.",
  "There was an incoming wire of $18,500 on March 27, 2025.",
  "Nine cash deposits totaling $67,200 were made at Station Plaza.",
  "A cash deposit of $9,600 was made at Station Plaza on March 13, 2025.",
  "Cash deposits totaled $152,450.",
  "The outgoing wires were all sent on or after February 14, 2025.",
  "Every cash deposit was under $10,000.",
  "No cash deposit was over $10,000.",
  "None of the 20 cash deposits was over $10,000.",
  "Four of the 20 cash deposits were over $9,000.",
  "45 percent of the 20 cash deposits were made at Station Plaza.",
  "Nine cash deposits were made at Station Plaza, seven at Larkspur Ave and four at Mill Pond.",
  "Of the 20 cash deposits, nine were made at Station Plaza, seven at Larkspur Ave and four at Mill Pond.",
  "The largest cash deposit was $9,850 on March 5, 2025.",
  "The first cash deposit was made on February 3, 2025.",
  "The only incoming wire was $18,500 from Pellin Row Holdings Ltd on March 27, 2025.",
  "The only incoming wire was received from Pellin Row Holdings Ltd.",
  "The outgoing wires to Quayside Freight FZE were $20,300 on February 14, 2025 and $15,000 on February 28, 2025.",
  "The cash deposits ranged from $6,100 to $9,850.",
  "The average cash deposit was $7,622.50.",
  "The highest Balance was $99,749.76.",
  "The highest Balance was $99,749.76 on April 10, 2025.",
  "By amount, cash deposits made up 86.8 percent of money in.",
  "There were more cash deposits than outgoing wires.",
  "There were as many outgoing wires as card purchases.",
  "The average cash deposit fell from $7,425 in February 2025 to $7,416.67 in March 2025.",
  "The total of cash deposits rose from $44,550 in February 2025 to $66,750 in March 2025, or 49.8 percent.",
  "The number of cash deposits rose from 6 in February 2025 to 9 in March 2025.",
  "The North region had the most orders, 98.",
  "The most common Region was North, 98.",
  "The month with the most cash deposits was March 2025, 9.",
  "The North region had the highest total Revenue, $41,291.27.",
  "Every outgoing wire was sent within 2 days after a cash deposit.",
  "The 20 cash deposits were made on 19 different days.",
  "The Balance was $79,089.76 at the end of April 14, 2025.",
  "The Balance was never over $100,000.",
  "There were 3 different Region values.",
];
const FORMS = [];
const form = (pattern, meaning) => FORMS.push({ example: EXAMPLES[FORMS.length], parts: (pattern.match(/\[[^\]]*\]|\S+/g)).map((p) => (p.startsWith("[") ? p.slice(1, -1).split(/\s+/) : p)), meaning });
const picked = (w, s, pick) => {
  const rows = w.rows(s);
  if (!rows.length) return [];
  if (pick !== "first" && pick !== "last") {
    const keys = w.amounts(s, rows), edge = pick === "largest" || pick === "longest" ? most(keys) : least(keys);
    return rows.filter((_, i) => keys[i].cmp(edge) === 0);
  }
  const days = rows.map((r) => w.day(r)), gap = days.indexOf(null);
  if (gap >= 0) throw new CannotShow(`Row ${rows[gap].number} has no date.`);
  const edge = days.reduce((a, b) => (pick === "last" ? Math.max(a, b) : Math.min(a, b)));
  return rows.filter((_, i) => days[i] === edge);
};
const middle = (values, which) => {
  if (which === "average") return sum(values).over(q(values.length || 1));
  const order = values.length ? [...values].sort((a, b) => a.cmp(b)) : [ZERO];
  return order[Math.floor((order.length - 1) / 2)].plus(order[Math.floor(order.length / 2)]).over(q(2));
};
const shareThat = (w, s, m, wanted) => {
  if (wanted && m.shape.length - s.shape.length > 1 && m.shape.slice(s.shape.length).includes("time")) throw new CannotShow('Put the time first: "In March 2025, every ...". Behind the verb it can mean two things.');
  const rows = w.rows(s), fitting = new Set(w.rows(m).map((r) => r.number)), odd = rows.find((r) => fitting.has(r.number) !== Boolean(wanted));
  return check(m.label, wanted ? "all" : "none", `${comma(fitting.size)} of ${comma(rows.length)}${odd ? `; look at row ${odd.number}` : ""}`, fitting.size === wanted);
};
const partsRead = (w, parts) => {
  const sets = parts.map(([n, x, s]) => [n, x, s, w.rows(s)]);
  return { checks: sets.flatMap(([n, x, s, rows]) => [countOf(rows, s, n), x ? totalOf(w, rows, s, x) : null].filter(Boolean)), rows: sets.flatMap((x) => x[3]), told: sets.filter(([n]) => n.op === "=").flatMap(([, , s, rows]) => toldOf(rows, s)) };
};
const oneIs = (w, m) => check(m.label, "it", w.rows(m).length ? "it" : "not it", w.rows(m).length > 0);

form("there was|were {n:count} {s:set} [totaling {x:num}]", (w, { n, s, x }) => { const rows = w.rows(s); return reading(rows, [countOf(rows, s, n), x && totalOf(w, rows, s, x)], n.op === "=" && s); });
form("there was|were {l:tally}", (w, { l }) => partsRead(w, l));
form("there was|were no {s:set}", (w, { s }) => { const rows = w.rows(s); return { checks: [check(`number of ${s.label}`, "0", String(rows.length), !rows.length)], rows, told: [] }; });
form("there was a|an {s:one}", (w, { s }) => { const rows = w.rows(s); return reading(rows, [check(`number of ${s.label}`, "at least 1", String(rows.length), rows.length > 0)], rows.length === 1 && s); });
form("{n:count} {s:set} [totaling {x:num}] {m:did}", (w, { n, m, x }) => { const rows = w.rows(m); return reading(rows, [countOf(rows, m, n), x && totalOf(w, rows, m, x)], n.op === "=" && m); });
form("a|an {s:one} {m:did}", (w, { m }) => { const rows = w.rows(m); return reading(rows, [check(`number of ${m.label}`, "at least 1", String(rows.length), rows.length > 0)], rows.length === 1 && m); });
form("[the] [{n:count}] {s:set} totaled {x:num}", (w, { n, s, x }) => { const rows = w.rows(s); return reading(rows, [n && countOf(rows, s, n), totalOf(w, rows, s, x)], s); });
form("[all] the [{n:count}] {s:set} {m:all_did}", (w, { n, s, m }) => { const rows = w.rows(s); return reading(rows, [n && countOf(rows, s, n), shareThat(w, s, m, rows.length)], n && s); });
form("every|each {s:one} {m:did}", (w, { s, m }) => { const rows = w.rows(s); return reading(rows, [shareThat(w, s, m, rows.length)]); });
form("no {s:one} {m:did}", (w, { s, m }) => reading(w.rows(s), [shareThat(w, s, m, 0)]));
form("none of the [{n:count}] {s:set} {m:did}", (w, { n, s, m }) => { const rows = w.rows(s); return reading(rows, [n && countOf(rows, s, n), shareThat(w, s, m, 0)], n && s); });
form("{k:count} of the [{n:count}] {s:set} {m:did}", (w, { k, n, s, m }) => { const rows = w.rows(s), fitting = w.rows(m); return { checks: [...reading(rows, [n && countOf(rows, s, n)]).checks, countOf(fitting, m, k)], rows: fitting, told: k.op === "=" ? toldOf(fitting, m) : [] }; });
form("{p:pct} of the [{n:count}] {s:set} {m:did}", (w, { p, n, s, m }) => {
  const rows = w.rows(s), fitting = w.rows(m), share = q(100 * fitting.length).over(q(rows.length || 1));
  return { ...reading(rows, [n && countOf(rows, s, n), check(`share of ${m.label}`, told(p), say(rounded(share, 2), 0, "%"), fits(p, share, true))]), rows: fitting };
});
form("{p:named_parts}", (w, { p }) => partsRead(w, p));
form("of the {n:count} {s:set} , {p:parts}", (w, { n, s, p }) => {
  const rows = w.rows(s), read = partsRead(w, p), inside = p.flatMap(([, , part]) => w.rows(part)).map((r) => r.number), once = new Set(inside).size;
  const whole = inside.length === rows.length && once === inside.length && rows.every((r) => inside.includes(r.number));
  return { ...read, checks: [countOf(rows, s, n), check(`${s.label} in these parts`, `each of the ${comma(rows.length)} once`, `${comma(once)} of ${comma(rows.length)}, ${inside.length - once} of them twice`, whole), ...read.checks] };
});
form("the {pick:which} {s:one} was {x:num} [{v:verb}] [{m:more}]", (w, { pick, s, x, m }) => {
  const chosen = picked(w, s, pick), amounts = w.amounts(s, chosen);
  if (!chosen.length || amounts.some((a) => a.cmp(amounts[0]) !== 0) || (m && chosen.length > 1)) return reading(chosen, [check(`${pick} ${s.label}`, "one", `${chosen.length} rows alike`, false)]);
  const isIn = m && w.rows(m).includes(chosen[0]);
  return reading(chosen, [w.compare(`${pick} ${s.label}`, x, amounts[0], s.word.amount), m && check(m.label, `the ${pick} one`, isIn ? "it" : `row ${chosen[0].number}`, isIn)], m);
});
form("the {pick:which} {s:one} {m:did}", (w, { pick, s, m }) => { const chosen = picked(w, s, pick), fitting = w.rows(m), inside = chosen.filter((r) => fitting.includes(r)).length; return reading(chosen, [check(m.label, `the ${pick} one`, `${inside} of ${chosen.length} that are ${pick}`, inside === chosen.length)]); });
form("the only {s:one} was {x:num} [{v:verb}] [{m:more}]", (w, { s, x, m }) => { const rows = w.rows(s); return reading(rows, [check(`number of ${s.label}`, "1", String(rows.length), rows.length === 1), totalOf(w, rows, s, x), m && oneIs(w, m)], m ?? s); });
form("the only {s:one} {m:did}", (w, { s, m }) => { const rows = w.rows(s); return reading(rows, [check(`number of ${s.label}`, "1", String(rows.length), rows.length === 1), oneIs(w, m)], m); });
form("the [{n:count}] {s:set} was|were {l:items}", (w, { n, s, l }) => {
  const rows = w.rows(s), sets = l.map(([said, one]) => w.rows(one).filter((r) => fits(said, w.amounts(s, [r])[0])).map((r) => r.number)), names = sets.map((x) => x.join(","));
  const checks = l.map(([said, one], i) => {
    const problem = w.unitProblem(said, s.word.amount);
    if (problem) throw new CannotShow(problem);
    const times = names.filter((x) => x === names[i]).length;
    return check(`rows for ${told(said)}${one.label.startsWith(s.label) ? one.label.slice(s.label.length) : one.label}`, String(times), String(sets[i].length), sets[i].length === times);
  });
  const complete = l.length === rows.length && new Set(sets.flat()).size === rows.length;
  return reading(rows, [n && countOf(rows, s, n), check(`number of ${s.label}`, String(l.length), String(rows.length), complete), ...checks], s);
});
form("[the] {s:set} ranged from {a:num} to {b:num}", (w, { s, a, b }) => {
  const rows = w.rows(s), amounts = rows.length ? w.amounts(s, rows) : (w.amounts(s, []), [ZERO]);
  return reading(rows, [check(`number of ${s.label}`, "several", String(rows.length), rows.length > 1), w.compare(`smallest of ${s.label}`, a, least(amounts), s.word.amount), w.compare(`largest of ${s.label}`, b, most(amounts), s.word.amount)]);
});
form("the {pick:middle} {s:one} was {x:num}", (w, { pick, s, x }) => { const rows = w.rows(s); return reading(rows, [w.compare(`${pick} ${s.label}`, x, middle(w.amounts(s, rows), pick), s.word.amount, true)]); });
form("the {pick:measure} {c:numcol} [of {s:set}] was {x:num}", (w, { pick, c, s, x }) => {
  s ??= everyRow(w);
  const all = w.rows(s), rows = all.filter((r) => r.values[c] !== null), derived = pick === "average" || pick === "median";
  if (derived && rows.length < all.length) throw new CannotShow(`${all.length - rows.length} of these rows have no ${w.table.columns[c]}. Define a word for the rows that are meant.`);
  const values = w.numbers(c, rows), value = derived ? middle(values, pick) : pick === "total" ? sum(values) : values.length ? (pick === "highest" ? most : least)(values) : ZERO;
  return reading(rows, [w.compare(`${pick} ${w.table.columns[c]} of ${s.label}`, x, value, c, derived)], pick === "total" && s);
});
form("the {pick:edge} {c:numcol} [of {s:set}] was {x:num} {m:there}", (w, { pick, c, s, x, m }) => {
  s ??= everyRow(w);
  const rows = w.rows(s).filter((r) => r.values[c] !== null), values = w.numbers(c, rows), edge = values.length ? (pick === "highest" ? most : least)(values) : ZERO;
  const holders = rows.filter((_, i) => values[i].cmp(edge) === 0), there = w.rows(m), inside = holders.filter((r) => there.includes(r)).length;
  return reading(holders, [w.compare(`${pick} ${w.table.columns[c]} of ${s.label}`, x, edge, c), check(m.label, `the ${pick}`, `${inside} of ${holders.length} that have it`, inside === holders.length)]);
});
form("by {pick:way} , [the] {s:set} made up {p:pct} of [all] [the] {t:set}", (w, { pick, s, p, t }) => {
  const part = w.rows(s), whole = w.rows(t);
  if (pick === "amount" && s.word.amount !== t.word.amount) throw new CannotShow(`The amounts of "${s.label}" and "${t.label}" are in different columns.`);
  const [a, b] = [[s, part], [t, whole]].map(([x, rows]) => (pick === "amount" ? sum(w.amounts(x, rows)) : q(rows.length)));
  if (b.n <= 0n) throw new CannotShow(`"${t.label}" come to nothing.`);
  const inside = part.filter((r) => whole.includes(r)).length, share = a.over(b).times(HUNDRED);
  return reading(part, [check(`${s.label} that are ${t.label}`, "all", `${comma(inside)} of ${comma(part.length)}`, inside === part.length), check(`share of ${s.label}`, told(p), say(rounded(share, 2), 0, "%"), fits(p, share, true))]);
});
form("there were {pick:size} {s:set} than {t:set}", (w, { pick, s, t }) => { const a = w.rows(s), b = w.rows(t); return { checks: [check(`${s.label} against ${t.label}`, pick, `${comma(a.length)} against ${comma(b.length)}`, pick === "more" ? a.length > b.length : a.length < b.length)], rows: [...a, ...b], told: [] }; });
form("there were as many {s:set} as {t:set}", (w, { s, t }) => { const a = w.rows(s), b = w.rows(t); return reading([...a, ...b], [check(`${s.label} against ${t.label}`, "as many", `${comma(a.length)} against ${comma(b.length)}`, a.length === b.length)]); });
form("the {how:middle} {s:one} {pick:turn} from {x:num} {a:period} to {y:num} {b:period} [, or {q:pct}]", (w, e) => change(w, e, (rows) => middle(w.amounts(e.s, rows), e.how), e.s.word.amount, true));
form("the total of [the] {s:set} {pick:turn} from {x:num} {a:period} to {y:num} {b:period} [, or {q:pct}]", (w, e) => change(w, e, (rows) => sum(w.amounts(e.s, rows)), e.s.word.amount));
form("the number of {s:set} {pick:turn} from {x:count} {a:period} to {y:count} {b:period} [, or {q:pct}]", (w, e) => change(w, e, (rows) => q(rows.length), null));
function change(w, { s, pick, x, a, y, b, q: percent }, measure, column, derived = false) {
  if (w.frame || a[0] === null || a[1] === null || b[0] === null || b[1] === null || a[1] >= b[0]) throw new CannotShow("A change needs two periods, the earlier one first.");
  const [before, after] = [a, b].map((p) => w.rows(s, w.inTime(p)));
  if (derived && !(before.length && after.length)) throw new CannotShow("One of the two periods has none of these rows.");
  const first = measure(before), second = measure(after), way = second.cmp(first);
  const checks = [w.compare(`${s.label} ${a[2]}`, x, first, column, derived), w.compare(`${s.label} ${b[2]}`, y, second, column, derived), check("change", pick, way > 0 ? "rose" : way < 0 ? "fell" : "stayed the same", pick === "rose" ? way > 0 : way < 0)];
  if (percent) {
    if (first.n <= 0n) throw new CannotShow("A percentage needs something to start from.");
    const by = second.minus(first).abs().over(first).times(HUNDRED);
    checks.push(check("change in percent", told(percent), say(rounded(by, 2), 0, "%"), fits(percent, by, true)));
  }
  return { checks, rows: [...before, ...after], told: [...toldOf(before, s), ...toldOf(after, s)] };
}
form("the {g:group} had the {pick:rank} {s:set} [, {n:count}]", (w, { g, pick, s, n }) => leader(w, g, pick === "most", s, n, null, "number"));
form("the most common {c:col} [among {s:set}] was {v:cell} [, {n:count}]", (w, { c, s, v, n }) => leader(w, [c, v], true, s ?? everyRow(w), n, null, "number"));
form("the month with the {pick:rank} {s:set} was {m:month} [, {n:count}]", (w, { pick, s, m, n }) => {
  if (w.frame || !w.covers || m[1] < w.covers[0] || m[0] > w.covers[1]) throw new CannotShow("The table does not cover this month.");
  const months = [];
  for (let [year, month] = partsOf(w.covers[0]); dayOf(year, month, 1) <= w.covers[1]; month === 12 ? (year++, month = 1) : month++) {
    const a = dayOf(year, month, 1), b = lastOfMonth(year, month);
    months.push({ a, name: `${MONTH_NAMES[month - 1]} ${year}`, whole: w.covers[0] <= a && b <= w.covers[1], size: w.rows(s, w.inTime([a, b])).length });
  }
  const own = months.find((x) => x.a === m[0]), others = months.filter((x) => x !== own);
  const unsure = pick === "most" ? others.filter((x) => !x.whole) : own.whole ? [] : [own];
  if (unsure.length || (n && !own.whole)) throw new CannotShow(`The table does not cover all of ${(unsure[0] ?? own).name}, so this can still change.`);
  if (!others.length) throw new CannotShow("The table covers one month only.");
  const rival = others.reduce((x, y) => (pick === "most" ? (y.size > x ? y.size : x) : y.size < x ? y.size : x), others[0].size), mine = w.rows(s, w.inTime(m));
  return reading(mine, [check(`${s.label} in ${m[2]}`, `the ${pick}`, `${comma(own.size)}, and the next has ${comma(rival)}`, pick === "most" ? own.size > rival : own.size < rival), n && countOf(mine, s, n)], n && s);
});
form("the {g:group} had the {pick:edge} {how:sum} {c:numcol} [of {s:set}] [, {n:num}]", (w, { g, pick, how, c, s, n }) => leader(w, g, pick === "highest", s ?? everyRow(w), n, c, how));
function leader(w, [column, cell], top, s, n, c, how) {
  const by = new Map([...w.table.texts[column].values()].map((x) => [key(x), []]));
  for (const r of w.rows(s)) if (r.cells[column]) by.get(key(w.table.texts[column].get(r.cells[column]))).push(r);
  const of = (rows) => (c === null ? q(rows.length) : how === "average" ? middle(w.numbers(c, rows), "average") : sum(w.numbers(c, rows)));
  const mine = by.get(key(cell)), own = of(mine), others = [...by].filter(([k, rows]) => k !== key(cell) && (rows.length || how !== "average")).map(([, rows]) => of(rows));
  if (!others.length) throw new CannotShow(`${w.table.columns[column]} holds nothing to compare it with.`);
  const name = [...w.table.texts[column]].filter(([, x]) => key(x) === key(cell)).map(([text]) => text).sort((x, y) => (x < y ? -1 : 1))[0], rival = (top ? most : least)(others), ok = top ? own.cmp(rival) > 0 : own.cmp(rival) < 0;
  const ahead = check(`${how} for ${name}`, top ? "ahead of all others" : "behind all others", `${w.show(own, c, how === "average")}, and the next has ${w.show(rival, c, how === "average")}`, ok);
  return reading(mine, [ahead, n && w.compare(`${how} for ${name}`, n, own, c, how === "average")], n && how !== "average" && { ...s, about: [...s.about, column] });
}
form("every|each {s:one} was [{v:verb}] within {k:count} day|days after a|an {t:one}", (w, { s, k, t }) => {
  if (k.op !== "=" || w.frame) throw new CannotShow("Say the number of days without more or less, and without a period in front.");
  const rows = w.rows(s), days = new Set(w.rows(t).map((r) => w.day(r))), reach = Math.min(Number(k.num.value.n), 3650);
  const late = rows.find((r) => { const d = w.dayOf(r); for (let n = 1; n <= reach; n++) if (days.has(d - n)) return false; return true; });
  return reading(rows, [check(`${t.label} 1 to ${told(k)} days before each ${s.label}`, "always", late ? `not for row ${late.number}` : "always", !late)]);
});
form("the [{n:count}] {s:set} was|were [{v:verb}] on {k:count} different days", (w, { n, s, k }) => { const rows = w.rows(s), days = new Set(rows.map((r) => w.dayOf(r))); return reading(rows, [n && countOf(rows, s, n), check(`different days of ${s.label}`, told(k), String(days.size), fits(k, q(days.size)))], n && s); });
form("the {c:numcol} was {x:num} at the end of {d:when}", (w, { c, x, d }) => {
  const dated = w.table.rows.map((r) => [r.values[c] === null ? null : w.day(r), r]).filter(([day]) => day !== null);
  const up = dated.every(([day], i) => !i || dated[i - 1][0] <= day), down = dated.every(([day], i) => !i || dated[i - 1][0] >= day);
  if (w.frame || !w.covers || !(up || down)) throw new CannotShow("This needs a table in the order of its dates, and no period in front.");
  const upto = (up ? dated : [...dated].reverse()).filter(([day]) => day <= d).map(([, r]) => r);
  if (!upto.length || d > w.covers[1]) throw new CannotShow(`The table does not reach ${sayDay(d)}.`);
  return reading(upto.slice(-1), [w.compare(`${w.table.columns[c]} at the end of ${sayDay(d)}`, x, upto.at(-1).values[c].value, c)]);
});
form("the {c:numcol} was never {x:cmp}", (w, { c, x }) => {
  const rows = w.rows(everyRow(w)).filter((r) => r.values[c] !== null), problem = w.unitProblem(x, c);
  if (problem) throw new CannotShow(problem);
  const hit = rows.find((r) => fits(x, r.values[c].value));
  return reading(rows, [check(`${w.table.columns[c]} ${told(x)}`, "never", hit ? `${w.show(hit.values[c].value, c)} in row ${hit.number}` : "never", !hit)]);
});
form("there were {n:count} different {c:col} values [among {s:set}]", (w, { n, c, s }) => {
  const rows = w.rows(s ?? everyRow(w)).filter((r) => r.cells[c]), kind = w.table.kinds[c], values = new Set(rows.map((r) => (kind === "text" ? key(wordsOf(r.cells[c])) : kind === "number" ? `${r.values[c].value.n}/${r.values[c].value.d}` : r.values[c]))).size; // 5 and 5.00 are one
  return { ...reading(rows, [check(`different ${w.table.columns[c]} values`, told(n), String(values), fits(n, q(values)))]), rows: [] };
});

const RESERVED = new Set([
  ...FORMS.flatMap((f) => f.parts.flat()).filter((p) => !p.startsWith("{")).flatMap((p) => p.match(/[a-z]+/g) ?? []), ...Object.values(CHOICES).flatMap((c) => c.split(" ")), ...OPS.flatMap(([p]) => p.split(" ")),
  ...SPELLED.keys(), ...Object.keys(TIMES), ...MONTHS.keys(), "percent", "with", "whose", "had", "is", "through", "between", "before", "not", "without", "except", "other", "never", "about"]);
RESERVED.delete("day");
RESERVED.delete("days");

function* match(slots, parts, i, env) {
  if (!parts.length) { yield [env, i]; return; }
  const [head, ...rest] = parts;
  if (Array.isArray(head)) {
    yield* match(slots, rest, i, env);
    for (const [inner, j] of match(slots, head, i, env)) yield* match(slots, rest, j, inner);
  } else if (head.startsWith("{")) {
    const [name, kind] = head.slice(1, -1).split(":");
    for (const [value, j] of kind in CHOICES ? slots.choice(i, kind) : slots[kind](i, env)) { slots.reached(j); yield* match(slots, rest, j, { ...env, [name]: value }); }
  } else if (i < slots.t.length && head.split("|").includes(slots.low[i])) { slots.reached(i + 1); yield* match(slots, rest, i + 1, env); }
}

// ── Judging a sentence ─────────────────────────────────────────────────────────────────────────────────────────────

export function judgeSentence(world, text, start = 0) {
  const answer = (status, why, r = { checks: [], rows: [], told: [] }) => ({ text, start, end: start + text.length, status, why, checks: r.checks, rows: unique(r.rows.map((x) => x.number)).sort((a, b) => a - b), told: status === "PROVEN" ? r.told : [] });
  let tokens = tokensOf(text);
  if (tokens.at(-1)?.text === ".") tokens = tokens.slice(0, -1);
  const slots = new Slots(world, text, tokens), readings = [];
  let problem = "", closest = "";
  const openings = [[null, 0]];
  for (const [p, j] of slots.period(0)) if (slots.isAt(j, ",") !== null) openings.push([p, j + 1]);
  for (const [frame, at] of openings) for (const f of FORMS) {
    const came = slots.far, found = [...match(slots, f.parts, at, {})];
    if (slots.far > came) closest = f.example;
    for (const [env, stop] of found) {
      if (stop !== tokens.length || stop <= at) continue;
      world.frame = frame;
      try { readings.push(f.meaning(world, env)); } catch (why) { if (!(why instanceof CannotShow)) throw why; problem = why.message; } finally { world.frame = null; }
    }
  }
  if (problem) return answer("PERSON", problem);
  if (!readings.length) {
    const after = slots.asWritten(slots.far, Math.min(slots.far + 5, tokens.length));
    const two = slots.isAt(slots.far, ",", "and", "but", "while", ";") !== null ? " Make two sentences of it." : "";
    const like = closest && slots.far > 2 ? ` The closest form is "${closest}"` : "";
    return answer("PERSON", slots.hint || (after ? `This is not in the language from "${after}" on.` : "It stops too early.") + two + like);
  }
  const proven = readings.map((r) => r.checks.length > 0 && r.checks.every((c) => c.ok));
  if (unique(proven).length > 1) return answer("PERSON", "It can be read in two ways, and only one of them is true.");
  if (proven[0]) return answer("PROVEN", "The table shows it.", readings[0]);
  return answer("WRONG", readings[0].checks.filter((c) => !c.ok).map((c) => `${c.what.slice(0, 1).toUpperCase()}${c.what.slice(1)}: ${c.found}, not ${c.said}.`).join(" "), readings[0]);
}

// ── Judging a report ───────────────────────────────────────────────────────────────────────────────────────────────

const ABBREVIATIONS = new Set("mr mrs ms dr st no vs inc ltd co corp jr sr etc approx e.g i.e u.s".split(" "));
const WORDS_TITLE = /^#{0,6}\s*\**(?:the )?(?:words|definitions|what the words mean)\**:?$/i;

export function splitReport(text) {
  const pieces = [], words = [];
  let inWords = false, begun = -1, at = 0;
  const close = (end) => { if (begun >= 0) for (const [a, b] of sentencesIn(text, begun, end)) pieces.push([a, b, false]); begun = -1; };
  for (const line of text.match(/[^\n]*\n|[^\n]+$/g) ?? []) {
    const bare = line.trim(), title = /^\s*#{1,6}\s+/.exec(line), bullet = /^\s*(?:[-*•]|[0-9]{1,3}[.)])\s+/.exec(line), opens = WORDS_TITLE.test(bare);
    if (!bare || title || bullet || opens) close(at);
    if (opens) inWords = true;
    else if (title) { inWords = false; pieces.push([at + title[0].length, at + line.trimEnd().length, true]); }
    else if (bare && inWords && bare.includes(":")) words.push(bullet ? line.slice(bullet[0].length).trim() : bare);
    else if (bare) { inWords = false; if (begun < 0) begun = at + (bullet ? bullet[0].length : line.length - line.trimStart().length); }
    at += line.length;
  }
  close(text.length);
  return { pieces: pieces.filter(([a, b]) => text.slice(a, b).trim()), words };
}

function* sentencesIn(text, start, end) {
  let begin = start;
  const body = text.slice(start, end);
  for (const m of body.matchAll(/[.!?]["')*]*(?=\s|$)/g)) {
    const stop = start + m.index + m[0].length;
    const before = new RegExp(`[${W}.]+$`, "u").exec(text.slice(begin, start + m.index)), after = /^\s+(\S)/u.exec(text.slice(stop, end)), word = (before?.[0] ?? "").toLowerCase();
    if (m[0][0] === "." && after && (ABBREVIATIONS.has(word) || /^[a-z]$/.test(word) || (after[1] !== after[1].toUpperCase() && after[1] === after[1].toLowerCase()))) continue;
    yield [begin, stop];
    begin = stop + (after ? after[0].length - after[1].length : 0);
  }
  if (text.slice(begin, end).trim()) yield [begin, begin + text.slice(begin, end).trimEnd().length];
}

/** What the words say about the table itself, as they say it. */
export const settingsIn = (lines) => lines.filter((x) => ["covers", "currency", "dates", "numbers", "empty", "rows", "not rows"].includes(plain(same(x).split(":")[0]))).map((x) => x.trim());

export function makeWorld(table, lines) {
  const read = readTable(table, settings(lines));
  return new World(read, readWords(lines, read));
}

/** The text of a report as it will be judged and shown. Refuses what its reader may not see. */
export function readReport(report) {
  if (report.length > MAX_REPORT) throw new CannotRead("The report is too long.");
  report = clean(report);
  for (const m of [new RegExp(UNSEEN.source, "u").exec(report), /<(?:!--|\/?[A-Za-z])/.exec(report), /^ {0,3}\[[^\]\n]+\]:/m.exec(report)])
    if (m) throw new CannotRead(`The report holds something that its reader may not see, near "${report.slice(Math.max(0, m.index - 20), m.index + m[0].length + 20).replace(UNSEEN, " ").split(/\s+/).filter(Boolean).join(" ")}". Take out comments, HTML and hidden characters.`);
  return report;
}
/** Definitions that stand outside the report, one on each line. */
export const linesOf = (words) => clean(words).split("\n").filter((x) => x.trim() && !WORDS_TITLE.test(x.trim())).map((x) => x.trim().replace(/^[-*•]\s+/, ""));

/** Judge every sentence of a report. The answer has the same fields as `Result.to_dict()` in judge.py. */
export function judge(report, table, words = "") {
  report = readReport(report);
  const { pieces, words: own } = splitReport(report), lines = [...linesOf(words), ...own], world = makeWorld(table, lines);
  const sentences = pieces.map(([a, b, title]) => {
    const found = judgeSentence(world, report.slice(a, b), a);
    return title && found.status === "PERSON" && !digit(found.text) && !tokensOf(found.text).some((t) => SPELLED.has(t.low)) ? { ...found, status: "HEADING", why: "A title. Nobody has checked it." } : found;
  });
  const { by, left, silent } = whatIsMissing(world.table, sentences.flatMap((s) => s.told)), size = world.table.rows.length;
  const count = (status) => sentences.filter((s) => s.status === status).length;
  return {
    version: VERSION, counts: { PROVEN: count("PROVEN"), WRONG: count("WRONG"), PERSON: count("PERSON") }, rows: size, rows_accounted_for: size - left.reduce((n, g) => n + g.rows.length, 0), by, left_out: left, silent,
    sentences: sentences.map(({ told: _, ...s }) => s), words: world.words.names.filter((x) => x.line).map((x) => defined(world, x)), titles: sentences.filter((s) => s.status === "HEADING").map((s) => s.text), settings: settingsIn(lines), notes: world.table.notes, table: world.table,
  };
}

function defined(w, word) {
  const rows = w.table.rows.filter((r) => holds(word, r) === true), oneSum = word.amount !== null && !w.table.unclear[word.amount] && unique(rows.map((r) => w.table.money.get(r.number))).length < 2;
  const known = oneSum ? w.numbers(word.amount, rows.filter((r) => r.values[word.amount] !== null), word.sign) : [];
  const texts = w.table.kinds.flatMap((k, i) => (k === "text" ? [i] : [])), text = texts.length ? texts.reduce((a, b) => (w.table.texts[b].size > w.table.texts[a].size ? b : a)) : null;
  return { name: word.name, line: word.line, rows: rows.length, total: oneSum ? w.show(sum(known), word.amount) : "", examples: text === null ? [] : unique(rows.map((r) => r.cells[text]).filter(Boolean)).slice(0, 3), near: nearMisses(w, word, rows) };
}

/** Texts that are not counted although they hold the same letters: CASHIERS CHECK for CASH. */
function nearMisses(w, word, rows) {
  if (w.table.rows.length > 20_000) return [];
  const held = new Set(rows.map((r) => r.number));
  return unique(word.seeks.flatMap(([i, run]) => w.table.rows.filter((r) => !held.has(r.number) && (w.table.texts[i].get(r.cells[i]) ?? []).join("").includes(run.join(""))).map((r) => r.cells[i]))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).slice(0, 3);
}

function whatIsMissing(table, sets) {
  const kinds = table.columns.map((_, i) => kindsOf(table, i)), many = kinds.map((k) => new Set(k.values()).size);
  const covered = new Set(), spoken = many.map(() => 0), mentioned = new Set(sets.flatMap(([, about]) => [...about]));
  if (Math.max(0, ...many) < 2) for (const [rows] of sets) for (const r of rows) covered.add(r.number); // nothing divides the rows, so to count them all is all there is to say
  for (const [rows, about] of sets) for (const i of about) {
    const few = kinds[i].size ? new Set(rows.map((r) => kinds[i].get(r.number))).size <= Math.min(3, many[i] - 1) : table.kinds[i] === "text" && 2 * rows.length <= table.rows.length;
    if (few) { for (const r of rows) covered.add(r.number); spoken[i] += rows.length; }
  }
  let by = null;
  many.forEach((n, i) => { if (n > 1 && (by === null || spoken[i] > spoken[by] || (spoken[i] === spoken[by] && n > many[by]))) by = i; });
  const groups = new Map();
  for (const r of table.rows) if (!covered.has(r.number)) { const kind = by === null ? "rows" : kinds[by].get(r.number); if (!groups.has(kind)) groups.set(kind, []); groups.get(kind).push(r.number); }
  const left = [...groups].map(([label, rows]) => ({ label, rows })).sort((a, b) => b.rows.length - a.rows.length || (a.label < b.label ? -1 : a.label > b.label ? 1 : 0));
  return { by: by === null ? "" : table.columns[by], left, silent: table.columns.filter((_, i) => many[i] > 1 && !mentioned.has(i)) };
}

function kindsOf(table, column) {
  if (table.kinds[column] !== "text") return new Map();
  const kinds = new Map([...table.texts[column].keys()].map((text) => [text, (text.match(/[\p{L}\p{Nl}\p{No}]+/gu) ?? []).slice(0, 2).join(" ")]));
  const names = new Map([...kinds.values()].map((kind) => [plain(kind), kind]));
  if (names.size > Math.max(2, Math.min(20, Math.floor(table.rows.length / 2)))) return new Map();
  return new Map(table.rows.map((r) => [r.number, r.cells[column] ? names.get(plain(kinds.get(r.cells[column]))) : "(empty)"]));
}
