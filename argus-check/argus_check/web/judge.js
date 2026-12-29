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
  if (year < 1800 || year >= 2200) return null; // 9999-12-31 says "no end", and is no day
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day);
  return at.getUTCFullYear() === year && at.getUTCMonth() === month - 1 && at.getUTCDate() === day ? Math.round(at.getTime() / 86_400_000) : null;
}
const partsOf = (day) => { const d = new Date(day * 86_400_000); return [d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate()]; };
const yearOf = (day) => partsOf(day)[0];
const lastOfMonth = (year, month) => dayOf(month === 12 ? year + 1 : year, month === 12 ? 1 : month + 1, 1) - 1;
const MOMENT = /([0-9]{1,2}):([0-9]{2})(?::([0-9]{2}))?(?:\.[0-9]+)?\s*([AaPp][Mm])?/;
/** The second of the day, or -1 when the cell gives a day only. */
function readClock(text) {
  const m = MOMENT.exec(text);
  return m ? 3600 * (m[4] ? (+m[1] % 12) + (m[4].toLowerCase() === "pm" ? 12 : 0) : +m[1]) + 60 * +m[2] + +(m[3] ?? 0) : -1;
}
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
// A sign that belongs to a word stays with it: A+ and C# are not A and C, 30+ is not 30, and 5% and $5 are not 5. A sign
// between words only parts them, as in WIRE-OUT, REF#99 or WIRE/4471.
const WORD = /(?<![\p{L}\p{N}])[\p{L}\p{Nl}\p{No}]+(?:\+{1,2}(?![\p{L}\p{N}])|#(?!\s?[0-9])(?![\p{L}\p{N}])|-(?=$|[,;)\]/]))|[\p{L}\p{Nl}\p{No}]+(?:\?(?=$|[\s,;)\]]))?|(?:(?<![\p{L}\p{N}])(?:[-+]|[<>≤≥$€£¥₹]\s?))?[0-9]+(?:[+%](?![\p{L}\p{N}]))?/gu;
const wordsOf = (text) => (same(text).replace(/[\u2013\u2212]/g, "-").normalize("NFKC").toLowerCase().match(WORD) ?? []).map((w) => w.replace(/\s/g, ""));
const digit = (text) => /[0-9]/.test(text ?? "");
/** The words in the name of a column, also in OrderID and shipDate. */
const nameWords = (column) => wordsOf(column.replace(/(?<=[a-z]{2})(?=[A-Z])/g, " ")); // but kWh is one word
const JOIN = "\u0000";
const key = (words) => words.join(JOIN);
/** Where a run of words begins inside other words. */
const places = (run, words) => { const found = []; for (let i = 0; i + run.length <= words.length; i++) if (run.every((w, k) => words[i + k] === w)) found.push(i); return found; };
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
const setOf = (text) => new Set(text.split(" "));
// What the name of a column says about its numbers
const LENGTHS = setOf("minute hour second day week month year duration time wait length distance km kilometer mile meter metre height width depth");
const MEASURES = new Set([...LENGTHS, ...setOf("kg gram ton weight temperature score rating rate percent percentage ratio age count number quantity qty unit vote visitor visit line point size latitude longitude")]);
const MONEY = setOf("amount price revenue cost deposit withdrawal balance fee salary payment debit credit refund income expense budget spend tax paid");
const STATES = setOf("balance cumulative running stock inventory headcount member subscriber follower employee staff backlog occupancy capacity population level"); // how things stood, and not what a row added
const UNDONE = setOf("reversal reversed reversing refund refunded cancelled canceled cancellation void voided returned correction corrected adjustment chargeback duplicate declined rejected bounced"); // rows that say this may undo others
const RATES = setOf("rate percent percentage ratio score rating temperature age average avg mean median grade index per");
const PLAIN = setOf("date day time timestamp datetime when at on utc gmt local transaction posting posted post value event of the"); // a date that says no more than when
const IDS = setOf("id no nr number name code key ref reference");
const HOW_MANY = setOf("number of no nr count total quantity qty how many");
const QUANTITY = setOf("quantity qty unit piece pcs count");
const RANKS = setOf("place rank ranking position");
const SCALES = setOf("cent pence penny thousand k 000 million mio mn billion bn lakh crore hundred"); // Budget ($000)
const STATUS = setOf("status stage phase"); // how things are now, not how they were on the day of the row
const THOUSANDS = /(?<![\p{L}\p{N}])(?:t|k|m|mm|mn|mio|mln|mil|bn|b|tsd\.?)\s?[$€£¥₹]|[$€£¥₹]\s?(?:k|m|mm|mn|mio|mln|mil|bn|b)(?![\p{L}\p{N}])|(?<![\p{L}\p{N}])(?:tsd|mln|1,?000s|000s)(?![\p{L}\p{N}])|x\s?1,?000/iu; // T€, $MM
const REMARKS = setOf("remark note comment observation came happened"); // where somebody wrote what became of it in their own words
const FATES = new Set([...STATUS, ...setOf("state outcome result attendance decision payment paid")]); // what became of a row
const NOTHING = new Set(["", "-", "--", "—", "–", ".", "?", "n/a", "na", "n.a.", "#n/a", "none", "null", "nil", "nan", "unknown", "missing", "blank", "(blank)", "empty", "not available", "not applicable", "tbd", "tbc"]);
const OFF_BY = setOf("late early overdue delayed lost left remaining over under behind ahead"); // 95 minutes late are no 95 minutes
const UNITS = setOf("minute min hour hr h second sec s day week month km m cm mm mile kg g mg ton t l ml kwh mwh wh kw piece pcs unit");
const SUMS = setOf("total totals subtotal subtotals sum sums overall");
const some = (nouns, set) => [...nouns].some((x) => set.has(x));
/** Whether a column says what one piece costs: "Unit cost". And whether it holds kilograms, points or numbers of things, and no money. */
const apiece = (nouns) => nouns.has("unit") && some(nouns, MONEY);
const measured = (nouns) => [...nouns].some((x) => MEASURES.has(x) && (x !== "unit" || !apiece(nouns)));
const SUM = /^(?:(?:opening|closing|beginning|ending|starting|previous|final) balance|(?:balance )?(?:brought|carried) forward|[bc]\/f)\s*:?$/i;
const MIDDLES = setOf("average mean median avg");
/** Lines that add up others, and whether they say so. Where many lines speak of totals, as in a shop for Total Wine, only the numbers count. The first or the last line can be a sum without a word: "United Kingdom" below its countries. */
function sumsIn(lines) {
  const found = new Map(), says = (line) => line.some((c) => { const words = wordsOf(c); return SUM.test(c.trim()) || (words.length <= 5 && words.some((w) => SUMS.has(w))); }) || MIDDLES.has(plain(line.find((c) => c.trim()) ?? ""));
  const named = new Set(lines.filter(([, line]) => says(line)).map(([n]) => n)), many = 5 * named.size > Math.max(5, 2 * lines.length);
  const adds = (line, part) => {
    const numbers = line.map((c, i) => [i, readNumber(c)]).filter(([, x]) => x);
    return numbers.length > 0 && part.length > 0 && numbers.every(([i, x]) => sum(part.map((l) => readNumber(l[i])?.value ?? ZERO)).cmp(x.value) === 0) && (numbers.length > 1 || numbers[0][1].value.cmp(q(20)) >= 0);
  };
  let last = 0;
  for (const [n, line] of lines) if (named.has(n)) {
    const [above, since] = [0, last].map((first) => lines.filter(([k]) => first < k && k < n && !named.has(k)).map(([, l]) => l)), proven = adds(line, above) || adds(line, since);
    last = n;
    if (proven || !many) found.set(n, proven && since.length > 1);
  }
  if (lines.length > 3) for (const [n, line] of [lines[0], lines.at(-1)]) if (!found.has(n) && !line.some(isDate) && adds(line, lines.filter(([k]) => k !== n && !found.has(k)).map(([, l]) => l))) found.set(n, false);
  const read = lines.slice(0, 2_000).map(([, line]) => line.map((c) => readNumber(c))), counted = (read[0] ?? []).some((_, i) => { const own = read.map((l) => l[i]).filter(Boolean).map((x) => x.value); return own.length > 3 && own[0].cmp(own.at(-1)) < 0 && own.every((v, k) => !k || own[k - 1].cmp(v) <= 0); }); // a table that numbers its rows
  if (!counted) lines.slice(0, 2_000).forEach(([n, line], at) => { // "Europe" below its countries, in two columns at least
    if (found.has(n) || read[at].filter(Boolean).length < 2 || line.some(isDate)) return;
    for (let first = at - 2; first > Math.max(-1, at - 13); first--) if (lines.slice(first, at).every(([k]) => !found.has(k)) && adds(line, lines.slice(first, at).map(([, l]) => l))) { found.set(n, false); return; }
  });
  return found;
}
/** Lines such as "Printed by the finance team": one cell is filled, where others have several, and it is no date and no number. */
function notesIn(lines) {
  const filled = lines.map(([n, line]) => [n, line.filter((c) => c.trim())]), usual = filled.map(([, c]) => c.length).sort((a, b) => a - b)[Math.floor(filled.length / 2)] ?? 0;
  return new Set(filled.filter(([, c]) => usual > 2 && c.length === 1 && !readNumber(c[0]) && readDate(c[0]) === null).map(([n]) => n));
}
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
  const whole = below.filter(([, line]) => line.length === width), dated = whole.some(([, line]) => line.some(isDate)), sums = sumsIn(whole), remarks = notesIn(whole);
  for (const [n, line] of below) {
    const fitsWell = line.length === width, isSum = sums.has(n) || remarks.has(n);
    if (notRows.includes(n)) {
      if (dated ? line.some(isDate) : fitsWell && !isSum) faults.push(`Line ${n} looks like a record, so it cannot be left out: "${shown(line)}".`);
      notes.push(`Line ${n} is said to be no record: "${shown(line)}".`);
    } else if (!fitsWell) faults.push(`Line ${n} has ${line.length} cells and the table has ${width}: "${shown(line)}". Repair it (a number such as 90,000.00 needs quotation marks), or say in the words that it is no record: "Not rows: ${n}".`);
    else if (sums.get(n)) faults.push(`Line ${n} is the sum of the lines above it, and no record: "${shown(line)}". Say it in the words: "Not rows: ${n}".`);
    else if (isSum && !areRows.includes(n)) faults.push(`Line ${n} looks like a ${sums.has(n) ? "sum or an average" : "note"} and not like a record: "${shown(line)}". Say in the words what it is: "Not rows: ${n}" or "Rows: ${n}".`);
    else { if (areRows.includes(n)) notes.push(`Line ${n} is said to be a record: "${shown(line)}".`); body.push([n, line.map((c) => c.trim())]); }
  }
  if (faults.length) throw new CannotRead([...faults.slice(0, 8), ...(faults.length > 8 ? [`And ${faults.length - 8} more lines.`] : [])].join("\n"));
  if (!body.length) throw new CannotRead("The table has no rows.");
  const semicolons = text.split("\n")[lines[start][0] - 1]?.includes(";") ?? false;
  const read = columns.map((_, i) => {
    for (const [, cells] of body) if (nothing.has(plain(cells[i]))) cells[i] = "";
    return readColumn(body.map(([, cells]) => cells[i]), dayFirst, decimalComma, semicolons);
  });
  read.forEach((column, i) => {
    const old = column.kind === "date" ? body.map(([, cells]) => (/[0-9]{4}/.test(cells[i]) ? null : /[-/. ]([3-9][0-9])(?:[T ]|$)/.exec(cells[i]))).find(Boolean) : null;
    if (old) notes.push(`In ${columns[i]}, a year such as ${old[1]} was read as 19${old[1]}.`);
  });
  const rows = body.map(([number, cells], k) => ({ number, cells, values: read.map((c) => c.values[k]) }));
  const texts = columns.map((_, i) => new Map([...new Set(rows.map((r) => r.cells[i]).filter(Boolean))].map((t) => [t, wordsOf(t)])));
  const looks = read.map((c) => (c.kind === "number" ? { places: Math.max(0, ...unique(c.values.map((v) => v?.places ?? 0))), unit: c.values.find((v) => v?.unit)?.unit ?? "" } : { places: 0, unit: "" }));
  const full = columns.map((c) => key(wordsOf(c))), short = columns.map((c) => key(wordsOf(unbracketed(c)))), names = [...full, ...short];
  const called = full.map((w, i) => unique([w, ...(names.filter((x) => x === short[i]).length === 1 + (short[i] === w ? 1 : 0) ? [short[i]] : [])]).filter(Boolean).map((x) => x.split(JOIN)));
  const nouns = columns.map((c) => new Set(nameWords(c).map(singular))); // the words in the name of each column, in the singular
  const counted = (i) => some(nouns[i], setOf("currency ccy cur uom")) || (nouns[i].size === 1 && nouns[i].has("unit") && [...texts[i].keys()].every((t) => [...t].length <= 4)); // what the numbers are counted in: USD and EUR, or mg and g
  const coded = read.findIndex((c, i) => c.kind === "text" && texts[i].size && (counted(i) || [...texts[i].keys()].every((t) => Object.hasOwn(CODES, t.toLowerCase()))));
  const money = new Map(coded < 0 ? [] : rows.map((r) => [r.number, r.cells[coded].toUpperCase()]));
  const lists = texts.map((own) => { // per column a cell that holds several answers at once, such as "Java; SQL"
    const cells = new Set([...own.values()].map(key)), often = new Map(), parts = [...own.keys()].map((t) => [t, answers(t)]).filter(([, ps]) => ps.length);
    for (const [, ps] of parts) for (const p of new Set(ps)) often.set(p, (often.get(p) ?? 0) + 1);
    return parts.find(([t, ps]) => ps.every(Boolean) && (ps.some((p) => cells.has(p)) || (/[;|]/.test(t) && ps.some((p) => often.get(p) > 1))))?.[0] ?? "";
  });
  return { lists, columns, kinds: read.map((c) => c.kind), rows, notes, unclear: read.map((c) => c.question), settled: read.map((c) => c.settled), texts, looks, called, nouns, money, currencies: unique([...money.values()]) };
}
const unique = (list) => [...new Set(list)];
const columnNamed = (table, name) => table.columns.findIndex((c) => plain(c) === plain(name));

function readColumn(cells, dayFirst, decimalComma, semicolons) {
  const given = cells.filter(Boolean);
  if (given.length && given.every((c) => readDate(c) !== null || readDate(c, true) !== null)) {
    const pairs = given.map((c) => NUMERIC.exec(c)).filter(Boolean).map((m) => [+m[1], +m[3], m[0]]);
    const dayLeads = pairs.some(([a]) => a > 12), monthLeads = pairs.some(([, b]) => b > 12), doubtful = pairs.find(([a, b]) => a !== b)?.[2];
    if (!(dayLeads && monthLeads)) {
      let question = "", settled = "";
      if (doubtful && !dayLeads && !monthLeads) {
        const one = sayDay(readDate(doubtful)), other = sayDay(readDate(doubtful, true));
        if (dayFirst === null) question = `Does "${doubtful}" mean ${one} or ${other}? Say it in the words: "Dates: month first" or "Dates: day first".`;
        else settled = `"${doubtful}" is ${dayFirst ? other : one}, and not ${dayFirst ? one : other}.`; // only the report says so
      }
      const first = dayLeads || (dayFirst === true && !monthLeads);
      return { kind: "date", question, settled, values: cells.map((c) => (c ? readDate(c, first) : null)) };
    }
  }
  const ways = [false, true].map((way) => cells.map((c) => (c ? readNumber(c, way) : null)));
  const good = ways.map((numbers) => cells.every((c, i) => !c || numbers[i]) && unique(numbers.filter((n) => n?.unit).map((n) => n.unit)).length <= 1);
  if (good[0] || good[1]) {
    const differ = (a, b) => (a === null) !== (b === null) || (a !== null && (a.value.cmp(b.value) !== 0 || a.places !== b.places || a.unit !== b.unit));
    const odd = semicolons || given.some((c) => c.includes(".") || /^[^0-9]*0,[0-9]/.test(c)); // 1.500 is one and a half, or fifteen hundred
    const at = (decimalComma !== null || odd) && good[0] && good[1] ? cells.findIndex((_, i) => ways[0][i] && ways[1][i] && differ(ways[0][i], ways[1][i])) : -1, two = cells[at], as = (way) => say(ways[way ? 1 : 0][at].value);
    return { kind: "number", question: at >= 0 && decimalComma === null ? `Is the comma or the point in "${two}" the decimal one? Say it in the words: "Numbers: decimal comma" or "Numbers: decimal point".` : "", settled: at >= 0 && decimalComma !== null ? `"${two}" is ${as(decimalComma)}, and not ${as(!decimalComma)}.` : "", values: good[1] && (decimalComma || !good[0]) ? ways[1] : ways[0] };
  }
  return { kind: "text", question: "", settled: "", values: cells.map((c) => c || null) };
}

// ── The words a report defines ─────────────────────────────────────────────────────────────────────────────────────

const LINKS = new Set("at to from in by for via through with into against per near".split(" "));
const VERBS = setOf("made recorded listed entered booked posted placed sent received paid charged credited debited deposited withdrawn transferred issued drawn started ended finished opened closed created written ordered shipped delivered sold bought held run done logged measured taken");
const ALWAYS = ["made", "recorded", "listed"];
const ACTS = setOf("issued started ended finished opened closed created written shipped delivered"); // these say more than that there is a row
const STEMS = { sent: "send", paid: "pay", sold: "sale", bought: "purchas", drawn: "draw", withdrawn: "withdraw", shipped: "ship", transferred: "transfer", logged: "log", written: "writ", taken: "take", received: "recei" };
/** The answers in a cell that holds several at once, such as "Java; SQL". */
const answers = (text) => { const sign = [/[;|]/, /,/, /\s*[&+/]\s*|\s+and\s+/].find((s) => s.test(text)); return sign ? text.split(sign).map((p) => key(wordsOf(p))) : []; };
const several = (column, example) => `Some cells of ${column} hold several answers at once, such as "${example}". Define a word with: ${column} contains "...".`;
const DENIALS = setOf("no not non without never denies denied");
const REFS = setOf("ref inv invoice no nr num id po tx txn trn trace acct account auth conf seq key card chk order"); // before a number they end a name
const TAILS = setOf("br branch fze llc ltd limited inc srl co company corp corporation gmbh sa ag nv bv plc lp llp pte pty spa sarl kg ab oy"); // may be left out behind a name
const NAME = /^[a-zà-öø-ÿ]+(?:['-][a-zà-öø-ÿ]+)*(?: [a-zà-öø-ÿ]+(?:['-][a-zà-öø-ÿ]+)*){0,3}$/; // no letters of other alphabets that look the same
const FORMS_OF = { ltd: "ltd", limited: "ltd", inc: "inc", llc: "llc", gmbh: "gmbh", sa: "sa", ag: "ag", nv: "nv", bv: "bv", plc: "plc", lp: "lp", llp: "llp", srl: "srl", spa: "spa", fze: "fze" }; // two firms can share a name
/** Whether a column has its name from what the verb says, as Ship Date from "shipped", and from nothing else than the things: Expected delivery, Payment due and Ship by are plans. */
function speaks(verb, column, things = "") {
  const names = nameWords(column), own = new Set(things.split(/\s+/).filter(Boolean).map(singular)), stem = STEMS[verb] ?? (verb ?? "").replace(/ed$/, ""), hit = new Set(verb ? names.filter((w) => w.startsWith(verb) || w.startsWith(stem)) : []);
  return hit.size > 0 && names.every((w) => hit.has(w) || PLAIN.has(w) || w === "actual" || own.has(singular(w)));
}
/** The words from a "no" up to what was sought, in one part of a sentence: "no cough or fever". */
function denial(text, run) {
  for (const part of text.split(/[.,;:!?()]|(?<![\p{L}\p{N}_])but(?![\p{L}\p{N}_])/u)) {
    const words = wordsOf(part);
    for (const at of places(run, words)) { const begin = words.findIndex((x, k) => k < at && DENIALS.has(x)); if (begin >= 0) return words.slice(begin, at + run.length).join(" "); }
  }
  return "";
}
/** Whether a cell of each of these rows begins with the verb: "Paid in full", but not "Not paid", nor "Part paid". */
const saysSo = (t, rows, verb) => t.kinds.some((kind, i) => kind === "text" && rows.size > 0 && t.rows.every((r) => !rows.has(r.number) || t.texts[i].get(r.cells[i])?.[0] === verb));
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
  for (const [pattern, less, end] of [[/.{2}ies$/, 3, "y"], [/(?:ss|sh|ch|x|z)es$/, 2, ""], [/[^sui]s$/, 1, ""]]) if (pattern.test(last)) { last = last.slice(0, -less) + end; break; }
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
      if (!/^\s*"[^"]+"(?:(?:\s*,\s*|\s+or\s+|\s+and\s+)"[^"]+")*\s*$/.test(rest) || !quotedIn(rest).every((x) => NOTHING.has(plain(x)))) throw new CannotRead(`I cannot read "${raw.trim()}". Only signs and words that say nothing can stand for an empty cell. Write for example: Empty: "N/A", "-"`);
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
  const made = [], things = [], dates = table.kinds.flatMap((k, i) => (k === "date" ? [i] : []));
  let when = dates.length === 1 ? dates[0] : null, covers = null, currency = "";
  let money = new Set(table.kinds.flatMap((k, i) => (k === "number" && !measured(table.nouns[i]) && (table.looks[i].places === 2 || some(table.nouns[i], MONEY)) ? [i] : [])));
  const faults = [];
  for (const raw of lines) try {
    const line = same(raw), at = line.indexOf(":"), name = plain(at < 0 ? line : line.slice(0, at)), rest = at < 0 ? "" : line.slice(at + 1);
    const clauses = [...rest.matchAll(/(?:[^",;]|"[^"]*"|(?<=[0-9]),(?=[0-9]{3}))+/g)].map((m) => m[0].trim()).filter(Boolean);
    if (at < 0 || !clauses.length) throw new CannotRead(`I cannot read this definition: "${raw.trim()}". Write a name, a colon, and what it means.`);
    if (name === "currency") {
      const cut = rest.trim().indexOf(" in "), where = cut < 0 ? "" : rest.trim().slice(cut + 4);
      currency = cut < 0 ? rest.trim() : rest.trim().slice(0, cut);
      if (!["$", "€", "£", "¥", "₹"].includes(currency)) throw new CannotRead(`"${currency}" is not a currency sign I know. Write for example: Currency: $`);
      if (where) {
        const named = where.split(/\s*,\s*|\s+and\s+/).map((c) => columnNamed(table, c));
        money = new Set(named.filter((i) => i >= 0 && table.kinds[i] === "number"));
        if (money.size < named.length || [...money].some((i) => measured(table.nouns[i]))) throw new CannotRead(`I cannot read "${raw.trim()}". Behind "in" come the names of columns of money.`);
      }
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
      const each = clauses.length === 1 ? /^each different (.+)$/i.exec(clauses[0]) : null;
      if (!each) for (const clause of clauses) word = withClause(word, clause, table);
      if ([...made, ...things.map(([x]) => x)].some((w) => [w.name, w.one].some((n) => n === word.name || n === word.one))) throw new CannotRead(`"${word.name}" is defined twice.`);
      if (each) {
        const [index, left] = columnAtStart(each[1], table);
        if (left) throw new CannotRead(`I cannot read "${raw.trim()}". Write for example: Patients: each different Name`);
        if (table.lists[index]) throw new CannotRead(several(table.columns[index], table.lists[index]));
        things.push([word, index]); // where one patient can have several rows
      } else made.push(word);
    }
  } catch (fault) { if (!(fault instanceof CannotRead)) throw fault; faults.push(fault.message); }
  for (const word of made) try { word.states = fitsTheTable(word, table, when, money); } catch (fault) { if (!(fault instanceof CannotRead)) throw fault; faults.push(fault.message); }
  if (faults.length) throw new CannotRead(faults.join("\n"));
  const every = { name: "rows", one: "row", line: "", tests: [], amount: null, sign: 1, links: [], verbs: new Set(ALWAYS), about: [], seeks: [], limits: [] };
  const stated = unique(table.currencies.filter((c) => Object.hasOwn(CODES, c.toLowerCase())).map((c) => CODES[c.toLowerCase()]));
  if (currency && stated.length && (stated.length > 1 || stated[0] !== currency)) throw new CannotRead(`The words say ${currency}, and the table says ${table.currencies.filter(Boolean).sort().join(" and ")}.`);
  if (covers && when !== null) {
    const outside = table.rows.find((r) => r.values[when] !== null && (r.values[when] < covers[0] || r.values[when] > covers[1]));
    if (outside) throw new CannotRead(`The table is said to cover ${sayDay(covers[0])} to ${sayDay(covers[1])}, but row ${outside.number} is from ${sayDay(outside.values[when])}.`);
  }
  return { every, names: [...made, every], when, covers, currency, money, things };
}

/** A name and a verb may not say something else than the table does. Gives the verbs that only a status says. */
function fitsTheTable(word, table, when, money) {
  const held = table.rows.filter((r) => holds(word, r) === true), numbers = new Set(held.map((r) => r.number)), texts = table.kinds.flatMap((k, i) => (k === "text" ? [i] : [])), states = new Set();
  const days = when === null ? [] : held.map((r) => r.values[when]).filter((d) => d !== null), noun = word.one.split(" ").at(-1);
  if (["day", "date"].includes(noun) && new Set(days).size < days.length) throw new CannotRead(`"${word.name}": several of these rows are from the same day, so one row is not one of them. Call the rows what they are, such as "entries".`);
  table.columns.forEach((column, i) => { // is one row one of these things?
    const name = nameWords(column), number = table.kinds[i] === "number", thing = name.filter((w) => !IDS.has(w) && (!number || !HOW_MANY.has(w)));
    if (table.kinds[i] === "date" || !thing.length || singular(thing.at(-1)) !== noun) return;
    if (number && word.name === word.one) throw new CannotRead(`"${word.name}" is an amount, and nothing that can be counted. Call the rows what they are, such as "sales" or "runs".`);
    if (number && !money.has(i) && (thing.at(-1) !== noun || name.length > thing.length) && !name.some((w) => IDS.has(w) && !HOW_MANY.has(w)) && !IDS.has(name.at(-1))) throw new CannotRead(`"${word.name}": ${column} says how many there were, so one row is not one of them. Call the rows what they are, such as "days" or "runs", and put this name behind the number: "The runs totaled 512 ${plain(column)}." If it is money, say so in the words: "Currency: $ in ${column}".`);
    const different = new Set(held.map((r) => plain(r.cells[i])).filter(Boolean)).size, seen = new Map();
    const twice = table.rows.find((r) => { const k = plain(r.cells[i]); if (!k) return false; if (seen.has(k)) return true; seen.set(k, r.number); return false; });
    if (!money.has(i) && twice) throw new CannotRead(`"${word.name}": ${column} "${twice.cells[i]}" stands in rows ${seen.get(plain(twice.cells[i]))} and ${twice.number}, so one row is not one of them. Call the rows what they are, such as "lines" or "visits", and count the others with "There were ${different} different ${column} values."`); // "closed tickets" in a log of what happened to tickets
  });
  const packs = table.kinds.flatMap((k, i) => (k === "number" && table.nouns[i].size && [...table.nouns[i]].every((x) => QUANTITY.has(x)) ? [i] : []));
  const several = packs.flatMap((i) => held.filter((r) => r.values[i] && r.values[i].value.cmp(q(1)) !== 0).slice(0, 1).map((r) => [r, i]))[0];
  if (several) { // Laptop, 5 pieces, is one sale and five laptops
    const [r, i] = several, mine = [key(wordsOf(word.name)), key(wordsOf(word.one))];
    if (word.seeks.some(([, x]) => mine.includes(key(x)))) throw new CannotRead(`"${word.name}": row ${r.number} has ${r.cells[i]} in ${table.columns[i]}, so one row is not one of them. Call the rows what they are, such as "${word.one} sales" or "${word.one} orders".`);
    if (word.amount !== null && (some(table.nouns[word.amount], setOf("price rate")) || apiece(table.nouns[word.amount]))) throw new CannotRead(`"${word.name}": ${table.columns[word.amount]} is for one piece, and row ${r.number} has ${r.cells[i]} in ${table.columns[i]}. So it is not what the row comes to.`);
  }
  for (const [i, run] of word.seeks) for (const r of held) { // "contains fever" also finds "No cough or fever"
    const denial_ = denial(r.cells[i], run);
    if (denial_ && !word.seeks.some(([k, x]) => k === i && x.length > run.length && places(x, table.texts[i].get(r.cells[i])).length)) throw new CannotRead(`"${word.name}" also finds "${r.cells[i]}" in row ${r.number}. Leave that out with: ${table.columns[i]} does not contain "${denial_}".`);
  }
  const own = texts.filter((i) => word.about.includes(i)), named = calledSo(word, table, own.length ? own : texts), names = [key(wordsOf(word.name)), key(wordsOf(word.one))];
  const single = texts.map((i) => [i, new Set([...table.texts[i]].filter(([, said]) => names.includes(key(said))).map(([t]) => t))]).filter(([, called]) => called.size); // Type: Sale, Refund
  const calls = wordsOf(word.name).length > 1 ? named : single, isCalled = (r) => calls.some(([i, called]) => called.has(r.cells[i])), mixed = calls.length ? held.find((r) => !isCalled(r)) : undefined;
  if (mixed && held.some(isCalled)) throw new CannotRead(`"${word.name}": the table calls some of these rows so, but not row ${mixed.number}: "${calls.map(([i]) => mixed.cells[i]).filter(Boolean).join(" | ")}". Give that row a word of its own, or another name to both.`);
  for (const r of table.rows) {
    const at = numbers.has(r.number) ? undefined : named.find(([i, called]) => called.has(r.cells[i]));
    if (at) throw new CannotRead(`Row ${r.number} says "${r.cells[at[0]]}", but your word "${word.name}" does not hold it. A name that the table uses must hold every row with it. If this row is something else, add to the name what sets yours apart, such as "settled ${word.name}". If not, widen the word.`);
  }
  for (const verb of [...word.verbs].filter((v) => !ALWAYS.includes(v)).sort()) {
    const speak = table.kinds.flatMap((k, i) => (k === "date" && speaks(verb, table.columns[i], word.one) ? [i] : []));
    const state = texts.filter((i) => key(wordsOf(table.columns[i])) === verb || [...table.texts[i].values()].some((words) => words.length < 5 && words.includes(verb)));
    if (state.length && !speak.includes(when)) states.add(verb);
    if (speak.includes(when) || saysSo(table, numbers, verb)) continue;
    if (!speak.length && !state.length && !ACTS.has(verb)) continue;
    const where = speak.length || state.length ? `the table has "${table.columns[speak[0] ?? state[0]]}" for that${speak.length && when !== null ? `, and your dates are those of ${table.columns[when]}` : ""}` : "no column speaks of it";
    throw new CannotRead(`"${word.name}": the verb "${verb}" says more than these rows do: ${where}. Use "made" or "recorded".`);
  }
  return states;
}
/** The texts of the table that use this name: CASH DEPOSIT MILL POND for "cash deposits", OUTGOING WIRE for "wires", but not WIRE FEE. */
function calledSo(word, table, columns) {
  const runs = [wordsOf(word.name), wordsOf(word.one)];
  const so = (words) => {
    if (runs[0].length > 1) return runs.some((run) => places(run, words).some((at) => !at || !DENIALS.has(words[at - 1])));
    const kind = words.filter((w) => !digit(w)).slice(0, 2);
    return kind.length > 0 && runs.some((run) => run.length === 1 && run[0] === kind.at(-1)) && (kind.length < 2 || !DENIALS.has(kind[0]));
  };
  return columns.map((i) => [i, new Set([...table.texts[i]].filter(([, words]) => so(words)).map(([text]) => text))]);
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
  if (a.slice(0, -1).join(" ") !== b.slice(0, -1).join(" ") || !alike) throw new CannotRead(`"${one}" does not look like one of the "${many}". Only the last word may change, as in: Site visits (site visit).`);
  return { name: many, one, line, tests: [], amount: null, sign: 1, links: [], verbs: new Set(ALWAYS), about: [], seeks: [], limits: [] };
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
    if (some(table.nouns[index], STATES)) throw new CannotRead(`"${clause}": ${table.columns[index]} says how things stood. Over time it must not be added up, and no program can tell a statement from a list of accounts. "The highest ${table.columns[index]} was ..." needs no word.`);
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
    if (table.columns.some((c, k) => k !== index && key(wordsOf(c)) === plain(m[1]))) throw new CannotRead(`"${clause}": the table has a column "${m[1]}" of its own, so "${m[1]}" cannot mean ${table.columns[index]}.`);
    return { ...word, links: [...word.links, [plain(m[1]), index, m[2].toLowerCase()]] };
  }
  const [index, rest] = columnAtStart(clause, table);
  const quoted = quotedIn(rest).map(wordsOf), shape = plain(rest.replace(/"[^"]*"/g, '""'));
  const and = (test) => ({ ...word, about: [...word.about, index], tests: [...word.tests, test] });
  if (shape === "is empty") return and((r) => r.cells[index] === "");
  if (shape === "is not empty") return and((r) => r.cells[index] !== "");
  for (const [phrase, how, yes] of HOW) if (quoted.every((x) => x.length) && new RegExp(`^${phrase} ""(?: or "")*$`).test(shape)) {
    const test = textTest(index, how, quoted, yes), torn = table.lists[index] ? table.rows.find((r) => test(r) !== yes && answers(r.cells[index]).some((x) => quoted.some((run) => key(run) === x))) : null;
    if (torn) throw new CannotRead(`"${clause}": "${torn.cells[index]}" holds several answers at once, and this one is among them. Write: ${table.columns[index]} ${yes ? "contains" : "does not contain"} "${quotedIn(clause)[0]}".`); // who knows "SQL; Go" is one of the people who know SQL
    return { ...and(test), seeks: [...word.seeks, ...(yes ? quoted.map((x) => [index, x]) : [])] };
  }
  if ((m = /^is(?: (over|under|at least|at most))? (\S+)$/.exec(shape)) && table.kinds[index] === "number") {
    const number = readNumber(m[2]), than = THAN[m[1] ?? "="];
    if (number && table.unclear[index]) throw new CannotRead(table.unclear[index]);
    if (number) return { ...and((r) => (r.values[index] === null ? null : than(r.values[index].value.cmp(number.value)))), limits: [...word.limits, ...(number.value.n ? [[index, shape]] : [])] }; // over 0 is money in, and nobody asks
  }
  throw new CannotRead(`I cannot read "${clause}". Write for example: Description begins with "CASH DEPOSIT".`);
}

function textTest(index, how, runs, yes = true) {
  const known = new Map();
  const equal = (a, b) => a.length === b.length && a.every((w, i) => w === b[i]);
  const fits = (words) => runs.some((r) => (how === "contains" ? places(r, words).length > 0 : how === "is" ? equal(words, r) : how === "begins" ? equal(words.slice(0, r.length), r) : equal(words.slice(-r.length), r)));
  return (row) => {
    const cell = row.cells[index];
    if (!known.has(cell)) known.set(cell, fits(wordsOf(cell)));
    return cell || yes ? known.get(cell) === yes : null; // a test without a result was not "not positive"
  };
}

function whyNoNumbers(table, index) {
  const odd = table.rows.find((r) => r.cells[index] && !readNumber(r.cells[index]));
  return odd ? ` ${table.columns[index]} holds "${odd.cells[index]}" in row ${odd.number}.` : "";
}

// ── What a sentence says ───────────────────────────────────────────────────────────────────────────────────────────

const HUNDRED = q(100);
const within = (off, times, actual) => off.times(q(times)).cmp(actual) <= 0;
/** Averages and shares (`derived`) are written rounded, and so is "$1.5 million". Rounding may change a number by 5 percent, and a share by a fifth. 99.6 percent is not all, nor 0.4 percent none. "About" allows one percent, or rounding: "about 50" for 49. */
function fits(said, actual, derived = false, share = true) {
  const { value, places: shown, unit } = said.num, off = value.minus(actual).abs(), size = actual.abs();
  if (said.op !== "=" && said.op !== "about") return THAN[said.op](actual.cmp(value));
  const near = within(off, 20, size), whole = value.times(q(10n ** BigInt(shown))), zeros = /0*$/.exec(String(whole.n))[0].length;
  const step = said.num.step ?? (said.op === "about" && whole.n ? new Q(10n ** BigInt(zeros), 10n ** BigInt(shown)) : ZERO);
  const fair = unit === "%" ? ((value.n !== 0n && value.cmp(HUNDRED) !== 0) || !share) && (within(off, 5, size) || within(off, 10, q(1))) : near;
  return off.n === 0n || (derived && fair && rounded(actual, shown).cmp(value) === 0) || (said.op === "about" && within(off, 100, size)) || (near && within(off, 2, step));
}
const told = (said) => (said.op === "=" ? (said.num.step ? "about " : "") : said.op + " ") + say(said.num.value, said.num.places, said.num.unit);
const check = (what, said, found, ok) => ({ what, said, found, ok });
const comma = (n) => n.toLocaleString("en-US");

/** What a proof made use of. From this follows everything that it takes for granted: see `premises`. sets: a word, its verb, whether a time chose its rows, the columns that did, and the rows. */
const newTrace = () => ({ sets: [], called: new Set(), amounts: new Set(), spoke: new Set(), summed: new Set(), lows: new Set(), none: new Set(), picked: new Set(), texts: new Set(), named: new Map(), exact: new Set(), least: new Set(), between: new Set(), each: new Set(), ranked: new Set(), ends: false, after: "" });

class World {
  constructor(table, words) {
    Object.assign(this, { table, words, frame: null, cells: new Map(), doubt: "", trace: newTrace() }); // doubt: why a true sentence shows nothing; trace: what a proof made use of
    this.held = new Map(words.names.map((w) => [w.name, new Set(table.rows.filter((r) => holds(w, r) === true).map((r) => r.number))])); // the rows of every word
    const days = words.when === null ? [] : table.rows.map((r) => r.values[words.when]).filter((d) => d !== null);
    this.span = days.length ? [days.reduce((a, b) => Math.min(a, b)), days.reduce((a, b) => Math.max(a, b))] : null; // the first and the last day of the table
    this.covers = words.covers ?? this.span;
  }
  cellsOf(word, column) {
    const k = word.name + JOIN + column;
    if (!this.cells.has(k)) this.cells.set(k, new Set(this.table.rows.filter((r) => r.cells[column] && holds(word, r) === true).map((r) => key(this.table.texts[column].get(r.cells[column])))));
    return this.cells.get(k);
  }
  /** A definition that finds no row has never been seen to find one: "there were no odd payments" would be true of any table. */
  hollow(word) { return this.held.get(word.name).size ? "" : `No row is a "${word.one}" as the report defines it. Whether the definition would find one is for a person.`; }
  /** "Every cash deposit was a daily taking" is no fact when the words were made so. */
  onlyNames(a, b) {
    const mine = this.held.get(a.name), others = this.held.get(b.name);
    const byName = [...mine].every((n) => others.has(n)) && (a.about.some((i) => b.about.includes(i)) || others.size === this.table.rows.length);
    return byName ? `The report defines its words so that every "${a.one}" is a "${b.one}". That is a name for these rows, and nothing that the table shows.` : "";
  }
  /** Whether a period holds every row of the table. */
  isAll([first, last]) { return this.span !== null && (first === null || first <= this.span[0]) && (last === null || last >= this.span[1]); }
  /** Why nobody can say what a time means for these rows: the day of something else, a status of today, or several columns of dates. */
  undated(s, order = false, period = null) {
    const i = this.words.when, { columns, kinds, nouns, texts } = this.table;
    if (i === null || this.shows(s.word, s.verb)) return "";
    const name = columns[i], dates = kinds.flatMap((k, n) => (k === "date" ? [n] : [])), own = new Set(s.word.one.split(" ").map(singular));
    if (s.word.states?.has(s.verb)) return `The table says that these were ${s.verb}, but not when: ${name} is another day. Write "recorded in March 2025".`;
    const yesNo = setOf("yes no y n true false"), now = unique([...s.word.about, ...s.about]).sort((a, b) => a - b).find((k) => some(nouns[k], STATUS) || (dates.includes(k) && k !== i) || (texts[k].size && [...texts[k].keys()].every((t) => yesNo.has(plain(t)))));
    if (now !== undefined && !s.verb && !order && !(period && this.isAll(period))) // a time that holds every row asks nothing of a status
      return `${columns[now]} says how things are now, and ${name} is an earlier day. Say what happened then: "${s.word.name} recorded in March 2025", or with a verb of your own such as "placed".`;
    if (s.word.tests.length && (!s.verb || ALWAYS.includes(s.verb))) for (const x of this.words.names.slice(0, -1)) if (!x.tests.length) for (const w of x.one.split(" ")) own.add(singular(w)); // with "Visits: any row", a Visit Date is the day of every part of them
    // "two hires in March" says when they were hired, and "Date paid" when a payment was made
    const plainly = nameWords(name).every((w) => PLAIN.has(w) || [...own].some((x) => [...x].length > 2 && (x.startsWith(STEMS[w] ?? w) || w.startsWith(x)))), named = dates.filter((k) => some(nouns[k], own));
    if ((plainly || order) && (dates.length === 1 || (named.length === 1 && named[0] === i))) return "";
    const verb = [...VERBS].sort().find((v) => speaks(v, name, s.word.one)), thing = nameWords(name).find((w) => !PLAIN.has(w));
    const why = dates.length > 1 ? `There are several dates: ${dates.map((k) => columns[k]).join(", ")}.` : `${name} says when something else was, or began, and not when these ${s.word.name} were there.`;
    return `${why} Say what you mean: "with ${name} in March 2025"${verb ? `, or "${verb} in March 2025", if you add verb "${verb}" to the word "${s.word.name}".` : thing && s.word.tests.length ? `. If every row is one ${thing}, say so in the words: "${thing[0].toUpperCase()}${thing.slice(1)}s: any row".` : "."}`;
  }
  dated(s, order = false) { const problem = this.undated(s, order); if (problem) throw new CannotShow(problem); this.trace.sets.push([s.word, s.verb ?? "", true, new Set(), []]); }
  /** Whether the day of a row is the day when that was done to it: Ship Date for "shipped". */
  shows(word, verb) { return this.words.when !== null && speaks(verb, this.table.columns[this.words.when], [word.one, ...this.words.names.slice(0, -1).filter((x) => !x.tests.length).map((x) => x.one)].join(" ")); }
  /** A column of quarters or years can have others than the calendar. Then "in Q1 2025" means two things. */
  fiscal(said, first, last) {
    const run = wordsOf(said).slice(1), k = key(run), { when } = this.words, { kinds, nouns, texts, rows, columns } = this.table;
    if (when === null || !run.length) return "";
    for (const [i, kind] of kinds.entries()) {
      if (![...texts[i].values()].some((x) => key(x) === k) || !(kind !== "number" || some(nouns[i], setOf("year quarter month period")))) continue;
      const own = rows.filter((r) => key(wordsOf(r.cells[i])) === k), inside = new Set(rows.filter((r) => r.values[when] !== null && (first === null || r.values[when] >= first) && (last === null || r.values[when] <= last)).map((r) => r.number));
      if (own.length && (own.length !== inside.size || own.some((r) => !inside.has(r.number)))) return `${columns[i]} says "${run.join(" ").toUpperCase()}" in other rows than ${columns[when]} does. Write "with ${columns[i]} ${run.join(" ").toUpperCase()}", or name the first and the last day.`;
    }
    return "";
  }
  /** Is -45,000 over 10,000? Nobody asks that of a payment, so the words have to say which way the money went. */
  belowZero(word) {
    if (word.amount === null) return "";
    const own = this.held.get(word.name), signed = (r) => (word.sign < 0 ? ZERO.minus(r.values[word.amount].value) : r.values[word.amount].value);
    const low = this.table.rows.find((r) => own.has(r.number) && r.values[word.amount] !== null && signed(r).n < 0n);
    return low ? `As "${word.name}" is defined, row ${low.number} comes to ${this.show(signed(low), word.amount)}, and "over", "largest" and "totaling" can mean two things below zero. Use "amount in minus ..." only for rows with a minus, and other words for the rest.` : "";
  }
  added(column, numbers) {
    const { nouns, columns } = this.table, own = nouns[column];
    if (!this.words.names.some((w) => w.amount === column) && !some(own, STATES) && !some(own, RATES)) throw new CannotShow(`Can ${columns[column]} be added up? A price cannot, a payment can. If it can, say so in the words: "..., amount in ${columns[column]}".`);
    if (some(own, STATES) || some(own, RATES) || this.unit(column) === "%" || apiece(own) || (own.has("price") && nouns.some((n) => some(n, setOf("quantity qty unit"))))) throw new CannotShow(`To add up ${columns[column]} means nothing.`);
    this.trace.summed.add(column);
    return sum(numbers);
  }
  /** The rows from the earliest to the latest, by the day and the clock. Nothing when the table is not in the order of its days. */
  inOrder(column) {
    const dated = this.table.rows.filter((r) => r.values[column] !== null).map((r) => [this.day(r), r]).filter(([day]) => day !== null), at = dated.map(([day, r]) => day * 86_400 + readClock(r.cells[this.words.when]));
    const up = at.every((x, i) => !i || at[i - 1] <= x), down = at.every((x, i) => !i || at[i - 1] >= x);
    return !(up || down) || (up && down && dated.length > 1) ? [] : up ? dated : dated.reverse();
  }
  /** Whether a column is a running balance: from row to row it changes by what another column says came in or went out. */
  /** By how much a column changes at every row, and what explains at least four of five of these steps: what another column says
   *  came in or went out, or what came in less what went out. */
  movesOf(column) {
    this.moves ??= new Map();
    if (this.moves.has(column)) return this.moves.get(column);
    const rows = this.inOrder(column).map(([, r]) => r), flows = this.table.kinds.flatMap((k, i) => (k === "number" && i !== column ? [i] : [])), moved = (r, i) => r.values[i]?.value ?? ZERO;
    const steps = new Map(rows.slice(1).map((r, i) => [r.number, r.values[column].value.minus(rows[i].values[column].value)])), same = (a, b) => a.cmp(b) === 0, against = (v) => ZERO.minus(v);
    const explains = (fits) => {
      let mayMiss = Math.floor(steps.size / 5);
      for (const r of rows.slice(1)) if (!fits(r, steps.get(r.number)) && --mayMiss < 0) return false;
      return steps.size > 1;
    };
    // one column without signs says how much and not which way; two of them, or one with signs, say both, and then both have to fit
    const signs = flows.filter((i) => rows.some((r) => r.values[i] && r.values[i].value.n < 0n)), others = (i) => flows.filter((k) => k !== i);
    const ways = [
      ...flows.filter((i) => !signs.includes(i)).map((i) => (r, step) => same(step.abs(), moved(r, i))),
      ...signs.flatMap((i) => [(r, step) => same(step, moved(r, i)), (r, step) => same(step, against(moved(r, i)))]),
      ...flows.flatMap((i) => others(i).map((k) => (r, step) => same(step, moved(r, i).minus(moved(r, k))))),
      ...signs.flatMap((i) => others(i).flatMap((k) => [(r, step) => same(step, moved(r, i).plus(moved(r, k))), (r, step) => same(step, against(moved(r, i).plus(moved(r, k))))])),
    ];
    this.moves.set(column, { steps, ways: ways.filter(explains) });
    return this.moves.get(column);
  }
  /** Whether one thing explains every step of a balance, and in its direction. Then a day ends with what it began with and all that
   *  moved in it, in whatever order its rows stand. If not, a day may be turned round, and nobody can say how it ended. A row that
   *  holds an amount is not explained by a balance that stood still. */
  follows(column) {
    const { steps } = this.movesOf(column), rows = this.inOrder(column).map(([, r]) => r).slice(1), flows = this.table.kinds.flatMap((k, i) => (k === "number" && i !== column ? [i] : []));
    const moved = (r, i) => r.values[i]?.value ?? ZERO, signed = (v, by) => (by > 0 ? v : ZERO.minus(v)), any = (r, some) => some.some((i) => moved(r, i).n !== 0n);
    const sums = [...flows.flatMap((i) => [[[i, 1]], [[i, -1]]]), ...flows.flatMap((i, at) => flows.slice(at + 1).flatMap((k) => [1, -1].flatMap((a) => [1, -1].map((b) => [[i, a], [k, b]]))))];
    return sums.some((parts) => rows.every((r) => steps.get(r.number).cmp(sum(parts.map(([i, by]) => signed(moved(r, i), by)))) === 0 && (any(r, parts.map(([i]) => i)) || !any(r, flows))));
  }
  /** Whether something explains how a column moves, as in a running balance. `only`: whether the same thing explains every step into
   *  these rows. */
  runsOn(column, only = []) {
    const { steps, ways } = this.movesOf(column);
    return ways.some((fits) => only.every((r) => !steps.has(r.number) || fits(r, steps.get(r.number))));
  }
  /** In a column of money that also holds minus signs, "over $10,000" and "highest" can mean the number or its size. */
  twoWays(column) {
    const low = this.table.rows.find((r) => r.values[column] && r.values[column].value.n < 0n), name = this.table.columns[column];
    return !low || !this.words.money.has(column) || some(this.table.nouns[column], STATES) ? "" : `Row ${low.number} has ${low.cells[column]} in ${name}, so "over", "under", "highest" and "lowest" can mean two things. Define a word for the money in, and one for the money out with "amount in minus ${name}".`;
  }
  highest(column) {
    const name = this.table.columns[column];
    if (some(this.table.nouns[column], RANKS)) throw new CannotShow(`Is the highest ${name} the first or the last? Name the row: "with ${name} 1".`);
    const problem = this.twoWays(column);
    if (problem) throw new CannotShow(problem);
  }
  /** Why the numbers of Budget ($000) or Amount (cents) are not dollars. */
  scale(column) {
    const name = this.table.columns[column], nouns = new Set([...this.table.nouns[column]].map((w) => w.replace(/^[$€£¥₹]+/, "")));
    const scaled = some(nouns, SCALES) || THOUSANDS.test(name) || [...nouns].some((n) => Object.hasOwn(CODES, n.slice(0, 3)) && ["k", "m", "mn", "mio", "bn", "tn"].includes(n.slice(3))) || (nouns.has("m") && (/[$€£¥₹]/.test(name) || [...nouns].some((x) => Object.hasOwn(CODES, x))));
    return scaled ? `The numbers of ${name} are not whole ones. Write the name of the column behind them: "5,200 ${name}".` : "";
  }
  /** A row without a number may hold any. Only where another column of money has it instead, as Deposits and Withdrawals do, is it none. */
  noGaps(column, rows) {
    const others = [...this.words.money].filter((i) => i !== column && !some(this.table.nouns[i], STATES) && !this.table.rows.some((r) => r.values[column] !== null && r.values[i] !== null)), gap = rows.find((r) => r.values[column] === null && !others.some((i) => r.values[i] !== null));
    if (gap) throw new CannotShow(`Row ${gap.number} has no ${this.table.columns[column]}, and nobody can say what it is. Define a word for the rows where it "is not empty".`);
  }
  /** What a column said last before the period in front of the sentence. A balance is still so when the period begins. */
  carried(column) {
    const start = this.frame?.[0] ?? null;
    if (start === null || this.words.names.some((w) => w.amount === column)) return [];
    const earlier = this.table.rows.filter((r) => r.values[column] !== null).map((r) => [this.day(r), r]).filter(([day]) => day !== null && day < start), last = earlier.reduce((a, [day]) => Math.max(a, day), -Infinity);
    return earlier.filter(([day]) => day === last).map(([, r]) => [r, r.values[column].value]);
  }
  /** The rows of a set. When a row does not say whether it belongs to it, nobody can count them. */
  rows(s, ...more) {
    this.doubt ||= s.doubt ?? "";
    const problem = this.frame ? this.undated(s, false, this.frame) : "", { when } = this.words;
    if (problem) throw new CannotShow(problem);
    const dated = this.shows(s.word, s.verb) ? [(r) => (r.values[when] === null ? null : true)] : []; // what has no ship date was not shipped
    const tests = [...s.word.tests, ...s.tests, ...more, ...dated, ...(this.frame ? [this.inTime(this.frame)] : [])], found = [];
    for (const r of this.table.rows) {
      const known = meets(tests, r);
      if (known === null) {
        const asked = this.table.columns.filter((_, i) => s.about.includes(i) && r.values[i] === null), gaps = asked.length ? asked : this.table.columns.filter((_, i) => r.values[i] === null && this.table.kinds[i] !== "text");
        throw new CannotShow(gaps.length ? `Row ${r.number} has no ${gaps.slice(0, 3).join(" and no ")}, so nobody can say whether it belongs to "${s.label}". If an empty cell means no, define a word for the rows where it "is not empty".` : `Row ${r.number} is in another currency, so it cannot be compared for "${s.label}".`);
      }
      if (known) found.push(r);
    }
    this.trace.sets.push([s.word, s.verb ?? "", more.length > 0 || this.frame !== null || s.shape.includes("time"), new Set([...s.word.about, ...s.about]), found.map((r) => r.number)]);
    if (s.then) this.trace.called.add(s.then.name);
    const used = new Set(s.shape.includes("amount") && s.word.amount !== null ? [s.word.amount] : []); // "over $1,000" takes the amount for what the invoice comes to, as "totaled" does
    for (const { exact } of s.tests) if (exact !== undefined) this.trace.exact.add(exact);
    for (const { picked, none, ranked } of s.tests) { if (picked !== undefined) this.trace.picked.add(picked); if (none !== undefined) this.trace.none.add(none); if (ranked !== undefined) { this.trace.ranked.add(ranked); used.add(ranked); } }
    for (const i of used) { this.trace.spoke.add(i); this.trace.lows.add(i); if (s.word.amount === i) this.trace.amounts.add(s.word.name); }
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
    const problem = this.belowZero(s.word);
    if (problem) throw new CannotShow(problem);
    this.trace.amounts.add(s.word.name);
    return this.numbers(s.word.amount, rows, s.word.sign);
  }
  numbers(column, rows, sign = 1) {
    if (this.table.unclear[column]) throw new CannotShow(this.table.unclear[column]);
    const units = unique(rows.map((r) => this.table.money.get(r.number) ?? "")).sort();
    if (units.length > 1) throw new CannotShow(`These rows are in ${units.slice(0, 4).map((u) => u || "nothing that the table names").join(" and ")}, so their numbers cannot be added up or compared.`);
    const gap = rows.find((r) => r.values[column] === null);
    if (gap) throw new CannotShow(`Row ${gap.number} has no ${this.table.columns[column]}. Define a word for the rows where it "is not empty".`);
    this.trace.spoke.add(column);
    return rows.map((r) => (sign < 0 ? ZERO.minus(r.values[column].value) : r.values[column].value));
  }
  averaged(column) { // a plain average of rates takes every row for as much as any other: 9% of two orders, and 1% of ninety
    if (column !== null && column !== undefined && (some(this.table.nouns[column], RATES) || this.unit(column) === "%")) this.trace.each.add(column);
  }
  unit(column) {
    const { unit } = this.table.looks[column], name = this.table.columns[column];
    if (!unit && this.scale(column)) return "";
    const code = wordsOf(name).find((x) => Object.hasOwn(CODES, x)), sign = [...name].find((c) => "$€£¥₹".includes(c)), stated = unique(this.table.currencies.filter(Boolean).map((c) => CODES[c.toLowerCase()] ?? c));
    return unit || (code ? CODES[code] : "") || sign || (this.words.money.has(column) ? (stated.length === 1 ? stated[0] : this.words.currency) : "");
  }
  unitProblem(said, column) {
    if (said.of !== undefined && !said.of.has(column)) return `This is not a number of ${this.table.columns[Math.min(...said.of)]}.`;
    const scale = column !== null && said.of === undefined ? this.scale(column) : "";
    if (scale) return scale;
    const sign = said.num.unit, unit = column === null ? "" : this.unit(column);
    if (!sign || sign === unit || (column !== null && this.table.currencies.length > 1)) return ""; // where every row has its own currency, the condition on the row looks at it
    if (sign === "%") return "The table does not give this in percent.";
    if (unit) return `The sentence says ${sign} and the table says ${unit}.`;
    if (column === null || measured(this.table.nouns[column])) return `The table does not give this in ${sign}.`;
    const name = this.table.columns[column];
    return `The table does not say in which currency ${name} is. Say it in the words: "Currency: ${sign}${this.words.money.has(column) ? "" : ` in ${name}`}".`;
  }
  show(value, column, derived = false) {
    const places = column === null ? 0 : this.table.looks[column].places;
    return say(derived ? rounded(value, Math.max(places, 2)) : value, places, column === null ? "" : this.unit(column));
  }
  compare(what, said, actual, column = null, derived = false) {
    const problem = this.unitProblem(said, column);
    if (problem) throw new CannotShow(problem);
    const ok = fits(said, actual, derived), found = this.show(actual, column, derived);
    if (!ok && said.op === "about" && nearly(said, actual)) throw new CannotShow(`Exactly it is ${found}. Whether that is "${told(said)}" is for a person. Write the number.`);
    if (!ok && said.op === "=" && said.num.value.n && rounded(actual, said.num.places).cmp(said.num.value) === 0 && within(actual.minus(said.num.value).abs(), 100, actual.abs())) throw new CannotShow(`Exactly it is ${found}. Write that, or "about ${told(said)}".`);
    return check(what, told(said), found, ok);
  }
}

/** 19 is about 20 to most people, and not to all of them. */
const nearly = (said, actual) => actual.minus(said.num.value).abs().times(HUNDRED).cmp(actual.abs().times(q(15))) <= 0;
const countOf = (rows, s, said) => {
  const n = q(rows.length), ok = fits(said, n);
  if (!ok && said.op === "about" && nearly(said, n)) throw new CannotShow(`Exactly it is ${comma(rows.length)}. Whether that is "${told(said)}" is for a person. Write the number.`);
  return check(`number of ${s.label}`, told(said), comma(rows.length), ok);
};
const totalOf = (w, rows, s, said) => { const amounts = w.amounts(s, rows); return w.compare(`total of ${s.label}`, said, w.added(s.word.amount, amounts), s.word.amount); };
const sizeOf = (rows, column) => sum(rows.filter((r) => r.values[column] !== null).map((r) => r.values[column].value.abs()));
/** "The North had the most sales" is said of their number and of the money. Both have to be so, or the number has to stand there. */
const inMoneyToo = (w, s, byNumber, byAmount) => {
  const column = s.word.amount, held = w.held.get(s.word.name);
  if (column === null || w.belowZero(s.word) || some(w.table.nouns[column], STATES) || some(w.table.nouns[column], RATES) || w.table.rows.some((r) => held.has(r.number) && r.values[column] === null)) return;
  if (byAmount((rows) => sizeOf(rows, column)) !== byNumber) throw new CannotShow(`By number or by ${w.table.columns[column]}? The two do not say the same here. Say how many there were of each.`);
};
/** "The cash deposit on March 13 totaled $16,650" speaks of one. When there were two, that is not so. */
const asMany = (rows, s) => (s.single === null || s.single === undefined || !rows.length || (rows.length === 1) === s.single ? null : check(`number of ${s.label}`, s.single ? "one" : "several", comma(rows.length), false));
/** Some rows that a sentence counts, adds up or describes, the columns by which it chose them, what it calls them, and whether it says how much they come to. */
const toldOf = (rows, s, much = false) => (rows.length ? [{ rows, by: new Set([...s.word.about, ...s.about]), name: s.word.name, said: s.label, much: much || (rows.length === 1 && s.shape.includes("amount")) }] : []);
const reading = (rows, checks, by = null, much = false) => ({ checks: [...(rows.length ? [] : [check("rows it speaks of", "some", "none", false)]), ...checks.filter(Boolean)], rows, told: by ? toldOf(rows, by, much) : [] });
/** "Over $5,000" is true of $152,450 as well. A sentence accounts for its rows only when it says how many or how much. */
const exact = (...said) => said.every((x) => !x || x.op === "=" || x.op === "about");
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
const TWICE = "Two conditions of one kind cannot both hold for one row. Write two sentences.";
const IN_BOTH = "Some rows would be in two parts of this list, so it reads as if there were more. Write two sentences.";
const EACH = 'Each of them, or all of them together? Write "were all over ..." or "Every ... had ...", or "totaled ...".';
const BOTH = 'The condition can belong to one of the two or to both. Put a time in front ("In March 2025, ..."), and give both the same kind of condition.';

class Slots {
  constructor(world, text, tokens) { Object.assign(this, { w: world, text, t: tokens, low: tokens.map((t) => t.low), far: 0, hint: "" }); }
  reached(i, hint = "") { if (i > this.far || (i === this.far && hint && !this.hint)) { this.far = i; this.hint = hint; } }
  isAt(i, ...phrases) {
    for (const phrase of phrases) { const words = phrase.split(" "); if (words.every((w, k) => this.low[i + k] === w)) return i + words.length; }
    return null;
  }
  /** Every stretch of words that begins here. Between the words may stand signs that names have, as in "Cobb & Sons" or "Wait (min)". */
  *runs(i) {
    let inside = 0, before = "";
    for (let j = i; j < this.t.length; j++) {
      const sign = this.t[j].text, words = wordsOf(sign), opens = j === i && "+-<>≤≥".includes(sign) && digit(this.t[j + 1]?.text);
      inside += (sign === "(" ? 1 : 0) - (sign === ")" ? 1 : 0);
      if (inside < 0 || (!words.length && !opens && (j === i || !JOINTS.has(sign)))) return;
      const got = wordsOf(this.text.slice(this.t[i].start, this.t[j].end)), now = key(got); // a sign can belong to the word before it: "A+"
      if (got.length && !inside && (words.length || sign === ")" || now !== before)) yield [got, j + 1];
      before = now;
    }
  }
  runAt(i, name) {
    for (const [run, j] of this.runs(i)) {
      if (key(run) === key(name)) return j;
      if (run.slice(0, -1).some((x, k) => x !== name[k])) return null;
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
    yield times ? [{ value: number.value.times(q(times)), places: 0, unit: number.unit, step: new Q(BigInt(times), 10n ** BigInt(number.places)) }, i + 2] : [number, i + 1];
  }
  *num(i) {
    const [op, j] = this.op(i);
    for (const [num, k] of this.bare(j)) {
      yield [{ num, op }, k];
      const units = new Map(); // the columns that can have the unit behind the number: "512.6 minutes", "90,637.1 kWh"
      for (const [index, names] of this.w.table.called.entries()) {
        if (this.w.table.kinds[index] !== "number") continue;
        for (const run of [...names, ...unitIn(this.w.table, index)]) { const end = this.runAt(k, run); if (end !== null) units.set(end, (units.get(end) ?? new Set()).add(index)); }
      }
      for (const end of [...units.keys()].sort((a, b) => a - b)) yield [{ num, op, of: units.get(end) }, end];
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
      else if (!num.unit) { const after = this.isAt(k, "percent", "per cent"); if (after !== null) yield [{ num: { ...num, unit: "%" }, op }, after]; }
    }
  }

  *when(i, env = null, column = null) {
    for (const [[month, day, year], j] of this.dateAt(i)) {
      const y = year ?? this.onlyYear(column), made = y === null ? null : dayOf(y, month, day);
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
  onlyYear(column) {
    const i = column ?? this.w.words.when;
    if (i === null || this.w.table.unclear[i]) return null;
    this.w.years ??= new Map();
    if (!this.w.years.has(i)) this.w.years.set(i, unique([...this.w.table.rows.map((r) => r.values[i]).filter((d) => d !== null), ...(i === this.w.words.when ? this.w.words.covers ?? [] : [])].map(yearOf)));
    return this.w.years.get(i).length === 1 ? this.w.years.get(i)[0] : null;
  }
  *period(i) {
    const c = this.w.covers;
    for (const [[a, b], j] of this.spans(i)) {
      if (!c || ((a === null || (c[0] <= a && a <= c[1])) && (b === null || (c[0] <= b && b <= c[1])))) {
        const problem = this.w.fiscal(this.asWritten(i, j), a, b);
        if (problem) this.reached(j, problem);
        else if (a === null || b === null || a <= b) yield [[a, b, this.asWritten(i, j)], j];
      } else {
        const known = `${sayDay(c[0])} to ${sayDay(c[1])}`, first = Math.max(a ?? c[0], c[0]), last = Math.min(b ?? c[1], c[1]);
        this.reached(j, `"${this.asWritten(i, j)}" reaches beyond the table. ` + (this.w.words.covers ? `It covers ${known}.` : `Its rows are from ${known}. If it covers more, say so in the words: "Covers: ... to ...".`)
          + (first < last ? ` Or write "between ${sayDay(first)} and ${sayDay(last)}".` : ""));
      }
    }
  }
  *spans(i, column = null) {
    const edges = { on: (d) => [d, d], before: (d) => [null, d - 1], after: (d) => [d + 1, null], "on or before": (d) => [null, d], "on or after": (d) => [d, null] };
    for (const [phrase, make] of Object.entries(edges)) {
      const j = this.isAt(i, phrase);
      if (j !== null) for (const [d, k] of this.when(j, null, column)) yield [make(d), k];
    }
    for (const [opening, middle] of [["between", ["and"]], ["from", ["to", "through"]]]) {
      const j = this.isAt(i, opening);
      if (j === null) continue;
      for (const [[month, day, year], k] of this.dateAt(j)) {
        const after = this.isAt(k, ...middle);
        if (after !== null) for (const [last, end] of this.when(after, null, column)) { const first = dayOf(year ?? yearOf(last), month, day); if (first !== null) yield [[first, last], end]; }
      }
    }
    const j = this.isAt(i, "in");
    if (j !== null) yield* this.span(j, column);
  }
  *span(j, column = null) {
    if (j < this.t.length) {
      const word = this.low[j], behind = this.low[j + 1] === "," ? j + 2 : j + 1, next = this.low[behind] ?? "", given = YEAR.test(next);
      if (YEAR.test(word)) yield [[dayOf(+word, 1, 1), dayOf(+word, 12, 31)], j + 1];
      const quarter = /^q([1-4])$/.exec(word), last = MONTHS.get(word) ?? (quarter ? 3 * +quarter[1] : null), year = given ? +next : this.onlyYear(column);
      if (year !== null && last !== null) yield [[dayOf(year, quarter ? last - 2 : last, 1), lastOfMonth(year, last)], given ? behind + 1 : j + 1];
    }
  }

  *col(i) {
    for (const [index, names] of this.w.table.called.entries()) for (const name of names) { const j = this.runAt(i, name); if (j !== null) yield [index, j]; }
  }
  /** `patients`, where the words say which column tells them apart. */
  *thing(i) { for (const x of this.w.words.things) { const j = this.isAt(i, x[0].name, x[0].one); if (j !== null) yield [x, j]; } }
  *numcol(i) {
    const { table, words } = this.w;
    for (const [index, j] of this.col(i)) {
      if (tellsApart(table).has(index) && words.names.some((x) => x.amount !== index && this.isAt(i, x.name, x.one) === j)) continue; // "the average invoice" is not the average of the numbers in a column called Invoice
      if (this.w.table.kinds[index] === "number" && !this.w.table.unclear[index]) yield [index, j];
      else if (this.w.table.unclear[index]) this.reached(j, this.w.table.unclear[index]);
      else this.reached(j, `${this.w.table.columns[index]} is not a column of numbers.${whyNoNumbers(this.w.table, index)}`);
    }
  }
  *value(i, column, how, word = null, link = "") {
    const sought = (word?.seeks ?? []).filter(([k]) => k === column).map(([, run]) => run), linking = new Set((word?.links ?? []).map(([x]) => x)), example = this.w.table.lists[column];
    const name = this.w.table.columns[column], cells = new Map([...this.w.table.texts[column].values()].map((c) => [key(c), c]));
    const quoted = this.t[i]?.text.startsWith('"') ?? false, longest = Math.max(0, ...unique([...cells.values()].map((c) => c.length)));
    for (const [run, j] of this.runs(i)) {
      if (run.length > longest || (quoted && j > i + 1) || (!quoted && run.some((x) => linking.has(x)))) break; // "from Checking to Savings" are two names
      if (how === "is") {
        if (cells.has(key(run)) && example) this.reached(j, several(name, example));
        else if (cells.has(key(run))) yield [run, j];
        continue;
      }
      const hits = [...cells].map(([k, c]) => [k, c, places(run, c)]).filter(([, , at]) => at.length);
      if (!hits.length) continue; // in the rows of the word the name has to stand as a whole; other rows only show that there is such a name
      const mine = word ? this.w.cellsOf(word, column) : new Set(), own = hits.filter(([k]) => mine.has(k)), used = own.length ? own : hits;
      const part = used.filter(([, c, at]) => !at.some((x) => isWhole(c, x, run, own.length ? link : null, sought))).map(([, c]) => c).sort(inOrder);
      const firms = unique(used.flatMap(([, c, at]) => at.map((x) => c[x + run.length]).filter((x) => x !== undefined && Object.hasOwn(FORMS_OF, x)).map((x) => FORMS_OF[x]))).sort();
      if (firms.length > 1) this.reached(j, `"${this.asWritten(i, j)}" can be ${firms.map((f) => f.toUpperCase()).join(" or ")}. Write the whole name.`);
      else if (!part.length || (!own.length && part.length < hits.length)) yield [run, j];
      else this.reached(j, `"${this.asWritten(i, j)}" is not the whole name in "${part[0].join(" ").toUpperCase()}". ${sought.length ? "Write the whole name, or let the word begin with all that stands before it." : `Use a word that begins with what stands before it, or, if each cell of ${name} is one name, say in the words: "${link}" is ${name}.`}`);
    }
    this.reached(i, `No ${name} ${how === "is" ? "is" : "contains"} "${this.asWritten(i, Math.min(i + 3, this.t.length))}".`);
  }
  *group(i) {
    for (const [index, kind] of this.w.table.kinds.entries()) {
      if (kind !== "text") continue;
      const cells = new Set([...this.w.table.texts[index].values()].map(key));
      for (const [run, j] of this.runs(i)) if (cells.has(key(run))) for (const name of this.w.table.called[index]) {
        const end = this.runAt(j, name), example = this.w.table.lists[index];
        if (end !== null && example) this.reached(end, several(this.w.table.columns[index], example));
        else if (end !== null) yield [[index, run], end];
      }
    }
  }

  *set(i, env, one = null) {
    for (const word of this.w.words.names) for (const [name, single] of [[word.name, false], [word.one, true]]) {
      const j = this.isAt(i, name);
      if (j === null || !(one === null || one === single || word.name === word.one)) continue;
      const s = { word, label: this.asWritten(i, j), tests: [], shape: [], about: [], doubt: this.w.hollow(word), single: word.name === word.one ? null : single, each: false, verb: "", then: null };
      yield* this.filters(j, s);
      for (const [verb, k] of this.verb(j, { s })) yield* this.filters(k, { ...s, verb, label: this.asWritten(i, k) });
    }
  }
  *one(i, env) { yield* this.set(i, env, true); }
  *more(i, env) { for (const [s, j] of this.filters(i, { ...env.s, verb: env.v || env.s.verb })) if (j > i) yield [s, j]; }
  *verb(i, env) { if (env.s.word.verbs.has(this.low[i])) yield [this.low[i], i + 1]; }
  *so(i, env) {
    yield* this.more(i, env);
    const at = this.isAt(i, "a", "an") ?? i;
    for (const word of this.w.words.names.slice(0, -1)) for (const name of new Set([word.name, word.one])) {
      const j = this.isAt(at, name);
      if (j !== null) yield* this.filters(j, { ...this.with(env.s, (r) => holds(word, r), "is", word.about, i, j), then: word, doubt: env.s.doubt || this.w.hollow(word) || this.w.onlyNames(env.s.word, word) });
    }
  }
  *did(i, env, allOfThem = false) {
    const j = this.isAt(i, "was", "were");
    if (j !== null) {
      const every = allOfThem ? this.isAt(j, "all") : null, k = every ?? j, inner = every === null ? env : { ...env, s: { ...env.s, each: true } };
      yield* this.so(k, inner);
      for (const [v, end] of this.verb(k, inner)) yield* this.more(end, { ...inner, v });
    }
    const h = this.isAt(i, "had");
    if (h !== null) for (const [test, column, k] of this.having(h)) yield [this.with(env.s, test, `had ${column}`, [column], i, k), k];
  }
  *all_did(i, env) { yield* this.did(i, env, true); }
  with(s, test, shape, about, i, j) { return { ...s, label: `${s.label} ${this.asWritten(i, j)}`, tests: [...s.tests, test], shape: [...s.shape, shape], about: [...s.about, ...about] }; }
  *filters(i, s, before = s.shape.length) {
    yield [s, i];
    this.reached(i);
    const at = s.shape.length && this.isAt(i, ",") !== null ? i + 1 : i;
    for (const [test, shape, about, j] of this.filter(at, s)) if (s.shape.slice(before).includes(shape)) this.reached(j, TWICE); else yield* this.filters(j, this.with(s, test, shape, about, at, j), before);
  }
  *filter(i, s) {
    const word = s.then ?? s.word;
    for (const [period, j] of this.period(i)) { const problem = this.w.undated(s, false, period); if (problem) this.reached(j, problem); else yield [this.w.inTime(period), "time", [], j]; }
    for (const [link, column, how] of word.links) for (const j of [this.isAt(i, link), this.isAt(i, `${link} the`)]) {
      if (j !== null) for (const [run, k] of this.value(j, column, how, word, link)) yield [known(column, textTest(column, how === "is" ? "is" : "contains", [run])), `${link} ${column}`, [column], k];
    }
    const inThe = this.isAt(i, "in the");
    if (inThe !== null) for (const [[column, cell], k] of this.group(inThe)) yield [known(column, textTest(column, "is", [cell])), `column ${column}`, [column], k];
    const withIt = this.isAt(i, "with", "whose");
    if (withIt !== null) for (const [test, column, k] of this.having(withIt, this.low[i] === "whose")) yield [test, `with ${column}`, [column], k];
    if (word.amount !== null) {
      const of = this.isAt(i, "of"), problem = this.w.belowZero(word);
      for (const [test, k] of this.numbers(of !== null ? this.num(of) : this.cmp(i), word.amount, word.sign)) if (problem) this.reached(k, problem); else yield [test, "amount", [], (of !== null ? this.isAt(k, "each") : null) ?? k];
    }
  }
  *having(i, whose = false) {
    const no = whose ? null : this.isAt(i, "no"), { rows, columns } = this.w.table;
    if (no !== null) for (const [column, k] of this.col(no)) {
      const number = this.w.table.kinds[column] === "number", nothing = rows.find((r) => (number && r.values[column]?.value.n === 0n) || (r.cells[column] && (NOTHING.has(plain(r.cells[column])) || ["no", "none", "not", "nil", "without"].includes(wordsOf(r.cells[column])[0]))))?.cells[column];
      if (nothing !== undefined) this.reached(k, `Some rows have "${nothing}" in ${columns[column]}. Is that none? Define a word with "${columns[column]} is empty" or "${columns[column]} is ${number ? nothing : `"${nothing}"`}".`);
      else yield [Object.assign((r) => r.cells[column] === "", { none: column }), column, k]; // which can also mean that nobody asked
    }
    if (!whose) {
      const [op, at] = this.op(i);
      for (const [num, k] of this.bare(at)) for (const [column, end] of this.col(k)) if (this.w.table.kinds[column] === "number") for (const [test, j] of this.numbers([[{ num, op, of: new Set([column]) }, end]], column, 1, true)) yield [test, column, j];
    }
    for (const [column, j] of this.col(whose ? i : this.isAt(i, "a", "an") ?? i)) {
      const k = whose ? this.isAt(j, "is", "was") ?? this.t.length : this.isAt(j, "of") ?? j, kind = this.w.table.kinds[column];
      if (kind === "text") for (const [run, end] of this.value(k, column, "is")) yield [known(column, textTest(column, "is", [run])), column, end];
      else if (kind === "number") for (const [test, end] of this.numbers([...this.num(k)].map(([said, e]) => [{ ...said, of: said.of ?? new Set([column]) }, e]), column, 1, true)) yield [test, column, end];
      else for (const [span, end] of column === this.w.words.when ? this.period(k) : this.spans(k, column)) yield [this.w.inTime(span, column), column, end];
    }
  }
  *numbers(found, column, sign = 1, byName = false) {
    const { money, currencies, unclear } = this.w.table;
    for (const [said, end] of found) {
      const problem = unclear[column] || this.w.unitProblem(said, column) || (byName && said.op !== "=" ? this.w.twoWays(column) : "");
      if (problem) this.reached(end, problem);
      else yield [Object.assign((r) => (r.values[column] === null || (currencies.length > 1 && (CODES[money.get(r.number).toLowerCase()] ?? money.get(r.number)) !== said.num.unit) ? null : fits(said, sign < 0 ? ZERO.minus(r.values[column].value) : r.values[column].value)), !byName ? {} : said.op !== "=" ? { ranked: column } : { exact: column }), end]; // a larger number is taken for more
    }
  }

  *there(i, env) { for (const [s, j] of this.filters(this.isAt(i, ",") ?? i, env.s ?? { ...everyRow(this.w), label: "row" })) if (j > i + 1) yield [s, j]; }
  *cell(i, env) { yield* this.value(i, env.c, "is"); }
  *all(i) { const j = this.isAt(i, "all"); if (j !== null) yield [true, j]; }
  /** A count behind the name of a month: in "March, 2025" the number is a year. */
  *times(i) { if (!YEAR.test(this.low[i] ?? "")) yield* this.count(i); }
  *month(i) { if (MONTHS.has(this.low[i])) for (const [[a, b], j] of this.span(i)) yield [[a, b, this.asWritten(i, j)], j]; }

  *tally(i) { yield* this.listed(i, (k) => this.counted(k)); }
  *counted(i) {
    for (const [n, j] of this.count(i)) for (const [s, k] of this.set(j)) {
      yield [[n, null, s], k];
      if (this.isAt(k, "totaling", "totalling") !== null) for (const [x, end] of this.num(k + 1)) yield [[n, x, s], end];
    }
  }
  *items(i, env) {
    const item = function* (k) { for (const [said, j] of this.num(k)) for (const [s, end] of this.filters(j, env.s)) yield [[said, s], end]; }.bind(this);
    yield* this.listed(i, item);
  }
  *parts(i, env) { for (const [first, j] of this.part(i, env)) yield* this.even(first, j, (k) => this.part(k, { ...env, v: first.at(-1).verb })); }
  *named_parts(i) {
    for (const [n, j] of this.count(i)) for (const [s, k] of this.set(j)) {
      if (s.shape.length) continue;
      for (const [first, m] of this.partAfter(n, k, { s }, true)) yield* this.even(first, m, (x) => this.part(x, { s, v: first.at(-1).verb }));
    }
  }
  *part(i, env) { for (const [n, j] of this.count(i)) yield* this.partAfter(n, j, env); }
  *partAfter(n, i, env, mustBe = false) {
    const totals = [[null, i], ...(this.isAt(i, "totaling", "totalling") !== null ? this.num(i + 1) : [])];
    for (const [total, j] of totals) {
      const be = this.isAt(j, "were", "was");
      const had = be === null ? this.isAt(j, "had") : null;
      if (had !== null) for (const [test, column, end] of this.having(had)) yield [[n, total, this.with(env.s, test, `had ${column}`, [column], j, end)], end];
      if (be === null && mustBe) continue;
      for (const [s, end] of this.so(be ?? j, env)) yield [[n, total, s], end];
      for (const [v, k] of this.verb(be ?? j, env)) for (const [s, end] of this.more(k, { ...env, v })) yield [[n, total, s], end];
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
const inOrder = (a, b) => { for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1; return a.length - b.length; };
/** In a sentence, an empty cell is no answer. "One store was in the North region" may be wrong when another has no region. */
const known = (column, test) => Object.assign((row) => (row.cells[column] ? test(row) : null), { picked: column });
/** The unit in a name: "Consumption kWh", "Hours to solve", "Lines added". Not in "Square feet", "EUR/kWh" or "Minutes late". */
function unitIn(table, column) {
  const name = wordsOf(table.columns[column]), others = table.nouns.filter((_, i) => i !== column && table.kinds[i] === "number"), first = name.length ? singular(name[0]) : "";
  if (name.length < 2 || table.columns[column].includes("/") || name.some((x) => ["square", "cubic", "sq", "cu", "per"].includes(x))) return [];
  const alone = !name.some((x) => OFF_BY.has(x)) && !others.some((n) => n.has(first) || (LENGTHS.has(first) && some(n, LENGTHS)));
  return [...(UNITS.has(singular(name.at(-1))) ? [name.slice(-1)] : []), ...(alone ? [name.slice(0, 1)] : [])];
}
/** Whether a name stands in a text as a whole: "Mexico" does not in NEW MEXICO SUPPLY CO, and nothing goes "to Checking" in TRANSFER FROM CHECKING TO SAVINGS. */
function isWhole(cell, at, run, link, sought) {
  const left = cell.slice(0, at), rest = cell.slice(at + run.length), first = rest.findIndex(digit), figures = first < 0 ? rest.length : first;
  const begins = link === null || !left.length || left.at(-1) === link || digit(left.at(-1)) || sought.some((x) => x.every((w, k) => left[left.length - x.length + k] === w));
  return begins && (!figures || LINKS.has(rest[0]) || (figures === 1 && rest.length > 1 && REFS.has(rest[0])) || TAILS.has(run.at(-1)) || rest.slice(0, figures).every((w) => TAILS.has(w)));
}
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
  "Of the 20 cash deposits, four were over $9,000.",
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
  "There were 12 different customers.",
];
const FORMS = [];
const form = (pattern, meaning) => FORMS.push({ example: EXAMPLES[FORMS.length], parts: (pattern.match(/\[[^\]]*\]|\S+/g)).map((p) => (p.startsWith("[") ? p.slice(1, -1).split(/\s+/) : p)), meaning });
const picked = (w, s, pick) => {
  const rows = w.rows(s);
  if (pick !== "first" && pick !== "last") {
    const keys = w.amounts(s, rows), column = s.word.amount;
    if (pick === "smallest" || pick === "shortest") w.trace.lows.add(column);
    if ((pick === "longest" || pick === "shortest") && !some(w.table.nouns[column], LENGTHS)) throw new CannotShow(`"${pick === "longest" ? "Longest" : "Shortest"}" is for times and lengths, and the amount of "${s.word.name}" is ${w.table.columns[column]}.`);
    if ((pick === "largest" || pick === "smallest") && column !== null && some(w.table.nouns[column], RATES)) throw new CannotShow(`${w.table.columns[column]} is no size. Write "The ${pick === "largest" ? "highest" : "lowest"} ${w.table.columns[column]} of ${s.word.name} was ...".`); // the largest student is not the one with 90 points
    if (!rows.length) return [];
    const edge = pick === "largest" || pick === "longest" ? most(keys) : least(keys), chosen = rows.filter((_, i) => keys[i].cmp(edge) === 0);
    ofWhat(w, s, pick, rows, chosen);
    return chosen;
  }
  w.dated(s, true);
  if (!rows.length) return [];
  const days = rows.map((r) => w.dayOf(r)), clocks = rows.map((r) => readClock(r.cells[w.words.when])), at = clocks.every((c) => c >= 0) ? days.map((d, i) => d * 86_400 + clocks[i]) : days;
  const edge = at.reduce((a, b) => (pick === "last" ? Math.max(a, b) : Math.min(a, b)));
  return rows.filter((_, i) => at[i] === edge);
};
/** The largest house is the dearest, or the one with the most room? When the table has several numbers for these rows, they have to agree, or the sentence has to name the column. */
function ofWhat(w, s, pick, rows, chosen) {
  const { table } = w, top = pick === "largest" || pick === "longest", long = pick === "longest" || pick === "shortest", noun = s.word.one.split(" ").at(-1);
  table.kinds.forEach((kind, i) => {
    const nouns = table.nouns[i];
    if (kind !== "number" || i === s.word.amount || rows.some((r) => r.values[i] === null) || some(nouns, STATES) || some(nouns, RATES) || some(nouns, RANKS) || (long && !some(nouns, LENGTHS))) return;
    const values = rows.map((r) => r.values[i].value), edge = (top ? most : least)(values), distinct = new Set(values.map((v) => `${v.n}/${v.d}`)).size === values.length;
    if (some(nouns, IDS) || [...nouns].every((x) => x === noun) || (distinct && most(values).minus(least(values)).cmp(q(3 * values.length)) < 0 && ![MEASURES, MONEY, QUANTITY].some((x) => some(nouns, x)))) return; // an order number is no size
    if (!chosen.some((r) => r.values[i].value.cmp(edge) === 0)) throw new CannotShow(`${pick[0].toUpperCase()}${pick.slice(1)} by ${table.columns[s.word.amount]} or by ${table.columns[i]}? Write "The ${top ? "highest" : "lowest"} ${table.columns[s.word.amount]} of ${s.word.name} was ...".`);
  });
}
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
  return { checks: sets.flatMap(([n, x, s, rows]) => [countOf(rows, s, n), x ? totalOf(w, rows, s, x) : null].filter(Boolean)), rows: sets.flatMap((x) => x[3]), told: sets.filter(([n, x]) => exact(n, x)).flatMap(([, x, s, rows]) => toldOf(rows, s, Boolean(x))) };
};
/** That there is none. With two times, "In March there were none in April", it would always be true. */
const none = (w, rows, s, n) => { if (w.frame && s.shape.includes("time")) throw new CannotShow(TWICE); return { checks: [countOf(rows, s, n)], rows, told: [] }; };
const isNone = (n, x) => n.op === "=" && n.num.value.n === 0n && !x;
/** With a period in front, what a column said last before it may still have been so when it began. */
const stillSo = (w, c, breaks) => { for (const [r, value] of w.carried(c)) if (breaks(value)) throw new CannotShow(`Before that time, in row ${r.number}, ${w.table.columns[c]} was ${w.show(value, c)}, and it may still have been so when the time began.`); };
const oneIs = (w, m) => check(m.label, "it", w.rows(m).length ? "it" : "not it", w.rows(m).length > 0);

form("there was|were {n:count} {s:set} [totaling|totalling {x:num}]", (w, { n, s, x }) => { const rows = w.rows(s); return isNone(n, x) ? none(w, rows, s, n) : reading(rows, [countOf(rows, s, n), x && totalOf(w, rows, s, x)], exact(n, x) && s, Boolean(x)); });
form("there was|were {l:tally}", (w, { l }) => {
  const held = l.map(([, x, s]) => [new Set(w.rows(s).map((r) => r.number)), Boolean(x)]), same = (a, b) => a.size === b.size && [...a].every((n) => b.has(n));
  if (held.some(([a, x], k) => a.size && held.slice(0, k).some(([b, y]) => same(a, b) || (x && y && [...a].some((n) => b.has(n)))))) throw new CannotShow(IN_BOTH); // "two refunds of $30 and two returned orders of $30", when they are the same two
  return partsRead(w, l);
});
form("there was|were no {s:set}", (w, { s }) => none(w, w.rows(s), s, { num: { value: ZERO, places: 0, unit: "" }, op: "=" }));
form("there was a|an {s:one}", (w, { s }) => { const rows = w.rows(s); return reading(rows, [check(`number of ${s.label}`, "at least 1", String(rows.length), rows.length > 0)], rows.length === 1 && s); });
form("{n:count} {s:set} [totaling|totalling {x:num}] {m:did}", (w, { n, m, x }) => { const rows = w.rows(m); return isNone(n, x) ? none(w, rows, m, n) : reading(rows, [countOf(rows, m, n), x && totalOf(w, rows, m, x)], exact(n, x) && m, Boolean(x)); });
form("a|an {s:one} {m:did}", (w, { m }) => { const rows = w.rows(m); return reading(rows, [check(`number of ${m.label}`, "at least 1", String(rows.length), rows.length > 0)], rows.length === 1 && m); });
form("[the] [{n:count}] {s:set} totaled|totalled {x:num}", (w, { n, s, x }) => { const rows = w.rows(s); return reading(rows, [n ? countOf(rows, s, n) : asMany(rows, s), totalOf(w, rows, s, x)], exact(n, x) && s, true); });
form("[{every:all}] the [{n:count}] {s:set} {m:all_did}", (w, { every, n, s, m }) => {
  const rows = w.rows(s);
  const sizes = m.shape.slice(s.shape.length).some((x) => x === "amount" || (x.startsWith("had ") && w.table.kinds[+x.slice(4)] === "number" && !some(w.table.nouns[+x.slice(4)], RATES)));
  if (sizes && !(every || m.each || s.single)) throw new CannotShow(EACH);
  return reading(rows, [n ? countOf(rows, s, n) : asMany(rows, s), shareThat(w, s, m, rows.length)], n && exact(n) && s);
});
form("every|each {s:one} {m:did}", (w, { s, m }) => { const rows = w.rows(s); return reading(rows, [shareThat(w, s, m, rows.length)]); });
form("no {s:one} {m:did}", (w, { s, m }) => {
  const rows = w.rows(s);
  if (!rows.length) throw new CannotShow(`There is no "${s.label}" at all, so to say that none was so would mislead. Write "There were no ...".`);
  return reading(rows, [shareThat(w, s, m, 0)]);
});
form("none of the [{n:count}] {s:set} {m:did}", (w, { n, s, m }) => { const rows = w.rows(s); return reading(rows, [n && countOf(rows, s, n), shareThat(w, s, m, 0)], n && exact(n) && s); });
form("{k:count} of the [{n:count}] {s:set} {m:did}", (w, { k, n, s, m }) => { const rows = w.rows(s), fitting = w.rows(m); return { checks: [...reading(rows, [n && countOf(rows, s, n)]).checks, countOf(fitting, m, k)], rows: fitting, told: exact(k) ? toldOf(fitting, m) : [] }; });
form("{p:pct} of the {n:count} {s:set} {m:did}", (w, { p, n, s, m }) => {
  const rows = w.rows(s), fitting = w.rows(m), share = q(100 * fitting.length).over(q(rows.length || 1));
  return { ...reading(rows, [countOf(rows, s, n), check(`share of ${m.label}`, told(p), say(rounded(share, 2), 0, "%"), fits(p, share, true))]), rows: fitting };
});
form("of the {n:count} {s:set} , {k:count} {m:did}", (w, { n, s, k, m }) => { const rows = w.rows(s), fitting = w.rows(m); return { checks: [...reading(rows, [countOf(rows, s, n)]).checks, countOf(fitting, m, k)], rows: fitting, told: exact(k) ? toldOf(fitting, m) : [] }; });
form("{p:named_parts}", (w, { p }) => partsRead(w, p));
form("of the {n:count} {s:set} , {p:parts}", (w, { n, s, p }) => {
  const rows = w.rows(s), read = partsRead(w, p), inside = p.flatMap(([, , part]) => w.rows(part)).map((r) => r.number), once = new Set(inside).size;
  const whole = inside.length === rows.length && once === inside.length && rows.every((r) => inside.includes(r.number)), own = new Set(rows.map((r) => r.number));
  if (!whole && once === inside.length && once < rows.length && inside.every((x) => own.has(x)) && countOf(rows, s, n).ok && read.checks.every((c) => c.ok)) throw new CannotShow(`Each number is right, but these parts hold ${comma(inside.length)} of the ${comma(rows.length)}. Say what the others were, or write it without "Of the ${comma(rows.length)} ${s.label},".`);
  return { ...read, checks: [countOf(rows, s, n), check(`${s.label} in these parts`, `each of the ${comma(rows.length)} once`, `${comma(once)} of ${comma(rows.length)}, ${inside.length - once} of them twice`, whole), ...read.checks] };
});
form("the {pick:which} {s:one} was {x:num} [,] [{v:verb}] [{m:more}]", (w, { pick, s, x, m }) => {
  const chosen = picked(w, s, pick), fitting = m ? w.rows(m) : [], inside = m ? chosen.filter((r) => fitting.includes(r)) : chosen, amounts = w.amounts(s, chosen);
  if (!chosen.length || amounts.some((a) => a.cmp(amounts[0]) !== 0) || (m && inside.length && chosen.length > 1)) throw new CannotShow(`${chosen.length} of them are the ${pick}, all alike. Say what is so of each, or name them one by one.`);
  const answer = reading(chosen, [w.compare(`${pick} ${s.label}`, x, amounts[0], s.word.amount), m && check(m.label, `the ${pick} one`, inside.length ? "it" : `row ${chosen[0].number}`, inside.length > 0)], exact(x) && m, true);
  if (m && !answer.checks.every((c) => c.ok)) {
    const among = picked(w, m, pick);
    if (among.length && fits(x, w.amounts(m, among)[0])) throw new CannotShow(`The ${pick} of all, or of these only? Put it so that it can mean one thing: "In March 2025, the ${pick} ..." or "The ${pick} ${s.word.one} in the North region was ...".`);
  }
  return answer;
});
form("the {pick:which} {s:one} {m:did}", (w, { pick, s, m }) => { const chosen = picked(w, s, pick), fitting = w.rows(m), inside = chosen.filter((r) => fitting.includes(r)).length; if (inside && inside < chosen.length) throw new CannotShow(`${chosen.length} of them are the ${pick}, all alike${pick === "first" || pick === "last" ? ", because the table does not say which came first on one day" : ""}, and this is so of some of them only.`); return reading(chosen, [check(m.label, `the ${pick} one`, `${inside} of ${chosen.length} that are ${pick}`, inside === chosen.length)]); });
form("the only {s:one} was {x:num} [,] [{v:verb}] [{m:more}]", (w, { s, x, m }) => { const rows = w.rows(s); return reading(rows, [check(`number of ${s.label}`, "1", String(rows.length), rows.length === 1), totalOf(w, rows, s, x), m && oneIs(w, m)], exact(x) && (m ?? s), true); });
form("the only {s:one} {m:did}", (w, { s, m }) => { const rows = w.rows(s); return reading(rows, [check(`number of ${s.label}`, "1", String(rows.length), rows.length === 1), oneIs(w, m)], m); });
form("the [{n:count}] {s:set} was|were {l:items}", (w, { n, s, l }) => {
  const rows = w.rows(s), sets = l.map(([said, one]) => w.rows(one).filter((r) => fits(said, w.amounts(s, [r])[0])).map((r) => r.number)), names = sets.map((x) => x.join(","));
  const checks = l.map(([said, one], i) => {
    const problem = w.unitProblem(said, s.word.amount);
    if (problem) throw new CannotShow(problem);
    const times = names.filter((x) => x === names[i]).length;
    return check(`rows for ${told(said)}${one.label.startsWith(s.label) ? one.label.slice(s.label.length) : one.label}`, String(times), String(sets[i].length), sets[i].length === times);
  });
  const listed = new Set(sets.flat()), missing = rows.find((r) => !listed.has(r.number));
  return reading(rows, [n && countOf(rows, s, n), check(`number of ${s.label}`, String(l.length), String(rows.length), l.length === rows.length), ...checks,
    missing && check("missing from the list", "", `row ${missing.number}, ${w.show(w.amounts(s, [missing])[0], s.word.amount)}`, false)], exact(...l.map(([said]) => said)) && s, true);
});
form("[the] {s:set} ranged from {a:num} to {b:num}", (w, { s, a, b }) => {
  const rows = w.rows(s), amounts = rows.length ? w.amounts(s, rows) : (w.amounts(s, []), [ZERO]);
  return reading(rows, [check(`number of ${s.label}`, "several", String(rows.length), rows.length > 1), w.compare(`smallest of ${s.label}`, a, least(amounts), s.word.amount), w.compare(`largest of ${s.label}`, b, most(amounts), s.word.amount)]);
});
form("the {pick:middle} {s:one} was {x:num}", (w, { pick, s, x }) => { const rows = w.rows(s); w.averaged(s.word.amount); w.trace.lows.add(s.word.amount ?? 0); return reading(rows, [w.compare(`${pick} ${s.label}`, x, middle(w.amounts(s, rows), pick), s.word.amount, true)]); });
form("the {pick:measure} {c:numcol} [of {s:set}] was {x:num}", (w, { pick, c, s, x }) => {
  s ??= everyRow(w);
  const all = w.rows(s), rows = all.filter((r) => r.values[c] !== null), derived = pick === "average" || pick === "median";
  if (derived && rows.length < all.length) throw new CannotShow(`${all.length - rows.length} of these rows have no ${w.table.columns[c]}. Define a word for the rows that are meant.`);
  w.noGaps(c, all);
  if (pick === "highest" || pick === "lowest") w.highest(c);
  const values = w.numbers(c, rows);
  if (derived && some(w.table.nouns[c], STATES)) throw new CannotShow(`The ${pick} of ${w.table.columns[c]} depends on how long each one stood, and the rows do not say that.`);
  if (derived) w.trace.each.add(c);
  if (pick === "highest" || pick === "lowest") { w.trace.ranked.add(c); if (!w.words.names.some((x) => x.amount === c)) w.trace.between.add(c); }
  if (derived || pick === "lowest") w.trace.lows.add(c);
  if (pick === "highest" || pick === "lowest") stillSo(w, c, (v) => values.length > 0 && (pick === "highest" ? v.cmp(most(values)) > 0 : v.cmp(least(values)) < 0));
  const value = derived ? middle(values, pick) : pick === "total" ? w.added(c, values) : values.length ? (pick === "highest" ? most : least)(values) : ZERO;
  return reading(rows, [asMany(rows, s), w.compare(`${pick} ${w.table.columns[c]} of ${s.label}`, x, value, c, derived)], pick === "total" && exact(x) && s, true);
});
form("the {pick:edge} {c:numcol} [of {s:set}] was {x:num} {m:there}", (w, { pick, c, s, x, m }) => {
  const sold = w.words.names.find((y) => y.amount === c);
  if (!s && m.shape.includes("time") && sold && !some(w.table.nouns[c], STATES) && !some(w.table.nouns[c], RATES)) throw new CannotShow(`Of what? Write "The ${pick} ${w.table.columns[c]} of ${sold.name} was ...".`); // the highest single one, or the best day?
  s ??= everyRow(w);
  const all = w.rows(s), rows = all.filter((r) => r.values[c] !== null);
  w.noGaps(c, all);
  w.highest(c);
  const values = w.numbers(c, rows), edge = values.length ? (pick === "highest" ? most : least)(values) : ZERO;
  stillSo(w, c, (v) => rows.length > 0 && (pick === "highest" ? v.cmp(edge) > 0 : v.cmp(edge) < 0));
  w.trace.ranked.add(c);
  if (!w.words.names.some((x) => x.amount === c)) w.trace.between.add(c);
  const holders = rows.filter((_, i) => values[i].cmp(edge) === 0), there = w.rows(m), inside = holders.filter((r) => there.includes(r)).length, own = there.filter((r) => r.values[c] !== null).map((r) => r.values[c].value);
  if ((!inside || !fits(x, edge)) && own.length && fits(x, (pick === "highest" ? most : least)(own))) throw new CannotShow(`The ${pick} of all, or of these only? With the time in front it means one thing: "In March 2025, the ${pick} ...".`);
  return reading(holders, [w.compare(`${pick} ${w.table.columns[c]} of ${s.label}`, x, edge, c), check(m.label, `the ${pick}`, `${inside} of ${holders.length} that have it`, inside === holders.length)]);
});
form("by {pick:way} , [the] {s:set} made up {p:pct} of [all] [the] {t:set}", (w, { pick, s, p, t }) => {
  const part = w.rows(s), whole = w.rows(t);
  if (!t.shape.every((x) => s.shape.includes(x)) || s.shape.includes("time") !== t.shape.includes("time")) throw new CannotShow(BOTH);
  if (pick === "amount" && (s.word.amount === null || s.word.amount !== t.word.amount)) throw new CannotShow(`"${s.label}" and "${t.label}" need their amounts in the same column.`);
  const [a, b] = [[s, part], [t, whole]].map(([x, rows]) => (pick === "amount" ? w.added(s.word.amount, w.amounts(x, rows)) : q(rows.length)));
  if (b.n <= 0n) throw new CannotShow(`"${t.label}" come to nothing.`);
  if (part.length === whole.length) w.doubt ||= w.onlyNames(s.word, t.word);
  const inside = part.filter((r) => whole.includes(r)).length, share = a.over(b).times(HUNDRED);
  return reading(part, [check(`${s.label} that are ${t.label}`, "all", `${comma(inside)} of ${comma(part.length)}`, inside === part.length), check(`share of ${s.label}`, told(p), say(rounded(share, 2), 0, "%"), fits(p, share, true))]);
});
form("there were {pick:size} {s:set} than {t:set}", (w, { pick, s, t }) => {
  const a = w.rows(s), b = w.rows(t);
  if (key([...s.shape].sort()) !== key([...t.shape].sort())) throw new CannotShow(BOTH);
  const column = t.word.amount, more = pick === "more", so = more ? a.length > b.length : a.length < b.length;
  if (column !== null && b.every((r) => r.values[column] !== null)) { const other = sizeOf(b, column); inMoneyToo(w, s, so, (size) => (more ? size(a).cmp(other) > 0 : size(a).cmp(other) < 0)); }
  return { checks: [check(`${s.label} against ${t.label}`, pick, `${comma(a.length)} against ${comma(b.length)}`, so)], rows: [...a, ...b], told: [] };
});
form("the {how:middle} {s:one} {pick:turn} from {x:num} {a:period} to {y:num} {b:period} [, or {q:pct}]", (w, e) => { w.averaged(e.s.word.amount); return change(w, e, (rows) => middle(w.amounts(e.s, rows), e.how), e.s.word.amount, true); });
form("the total of [the] {s:set} {pick:turn} from {x:num} {a:period} to {y:num} {b:period} [, or {q:pct}]", (w, e) => change(w, e, (rows) => w.added(e.s.word.amount, w.amounts(e.s, rows)), e.s.word.amount));
form("the number of {s:set} {pick:turn} from {x:count} {a:period} to {y:count} {b:period} [, or {q:pct}]", (w, e) => change(w, e, (rows) => q(rows.length), null));
function change(w, { s, pick, x, a, y, b, q: percent }, measure, column, derived = false) {
  if (w.frame || a[0] === null || a[1] === null || b[0] === null || b[1] === null || a[1] >= b[0]) throw new CannotShow("A change needs two periods, the earlier one first.");
  w.dated(s);
  const [before, after] = [a, b].map((p) => w.rows(s, w.inTime(p)));
  if (derived && !(before.length && after.length)) throw new CannotShow("One of the two periods has none of these rows.");
  const first = measure(before), second = measure(after), way = second.cmp(first);
  const checks = [w.compare(`${s.label} ${a[2]}`, x, first, column, derived), w.compare(`${s.label} ${b[2]}`, y, second, column, derived), check("change", pick, way > 0 ? "rose" : way < 0 ? "fell" : "stayed the same", pick === "rose" ? way > 0 : way < 0)];
  if (percent) {
    if (first.n <= 0n) throw new CannotShow("A percentage needs something to start from.");
    const by = second.minus(first).abs().over(first).times(HUNDRED);
    checks.push(check("change in percent", told(percent), say(rounded(by, 2), 0, "%"), fits(percent, by, true, false)));
  }
  const much = column !== null && !derived;
  return { checks, rows: [...before, ...after], told: exact(x, y) ? [...toldOf(before, s, much), ...toldOf(after, s, much)] : [] };
}
form("the {g:group} had the {pick:rank} {s:set} [, {n:count}]", (w, { g, pick, s, n }) => leader(w, g, pick === "most", s, n, null, "number"));
form("the most common {c:col} [among {s:set}] was {v:cell} [, {n:count}]", (w, { c, s, v, n }) => leader(w, [c, v], true, s ?? everyRow(w), n, null, "number", true));
form("the month with the {pick:rank} {s:set} was {m:month} [, {n:times}]", (w, { pick, s, m, n }) => {
  if (w.frame || !w.covers || m[1] < w.covers[0] || m[0] > w.covers[1]) throw new CannotShow("The table does not cover this month.");
  w.dated(s);
  const months = [];
  for (let [year, month] = partsOf(w.covers[0]); dayOf(year, month, 1) <= w.covers[1]; month === 12 ? (year++, month = 1) : month++) {
    const a = dayOf(year, month, 1), b = lastOfMonth(year, month);
    months.push({ a, b, name: `${MONTH_NAMES[month - 1]} ${year}`, whole: w.covers[0] <= a && b <= w.covers[1], size: w.rows(s, w.inTime([a, b])).length });
  }
  const own = months.find((x) => x.a === m[0]), others = months.filter((x) => x !== own);
  const unsure = pick === "most" ? others.filter((x) => !x.whole) : own.whole ? [] : [own];
  if (unsure.length || (n && !own.whole)) throw new CannotShow(`The table does not cover all of ${(unsure[0] ?? own).name}, so this can still change.`);
  if (!others.length) throw new CannotShow("The table covers one month only.");
  const rival = others.reduce((x, y) => (pick === "most" ? (y.size > x ? y.size : x) : y.size < x ? y.size : x), others[0].size), mine = w.rows(s, w.inTime(m));
  const most_ = pick === "most";
  if (!n) { const money = others.map((x) => w.rows(s, w.inTime([x.a, x.b]))); inMoneyToo(w, s, most_ ? own.size > rival : own.size < rival, (size) => money.every((rows) => (most_ ? size(mine).cmp(size(rows)) > 0 : size(mine).cmp(size(rows)) < 0))); }
  return reading(mine, [check(`${s.label} in ${m[2]}`, `the ${pick}`, `${comma(own.size)}, and the next has ${comma(rival)}`, pick === "most" ? own.size > rival : own.size < rival), n && countOf(mine, s, n)], n && exact(n) && s);
});
form("the {g:group} had the {pick:edge} {how:sum} {c:numcol} [of {s:set}] [, {n:num}]", (w, { g, pick, how, c, s, n }) => leader(w, g, pick === "highest", s ?? everyRow(w), n, c, how));
function leader(w, [column, cell], top, s, n, c, how, common = false) {
  if (c !== null && some(w.table.nouns[c], STATES)) throw new CannotShow(`The ${how} of ${w.table.columns[c]} means nothing.`);
  w.trace.texts.add(column);
  if (!top) w.trace.least.add(column);
  if (how === "average" || s.word === w.words.every) w.trace.each.add(c ?? column);
  const by = new Map([...w.table.texts[column].values()].map((x) => [key(x), []])), blank = w.rows(s).filter((r) => !r.cells[column]);
  for (const r of w.rows(s)) if (r.cells[column]) by.get(key(w.table.texts[column].get(r.cells[column]))).push(r);
  const of = (rows) => (c === null ? q(rows.length) : how === "average" ? middle(w.numbers(c, rows), "average") : w.added(c, w.numbers(c, rows)));
  const mine = by.get(key(cell)), own = of(mine), others = [...by].filter(([k, rows]) => k !== key(cell) && (rows.length || how !== "average")).map(([, rows]) => of(rows));
  if (!others.length) throw new CannotShow(`${w.table.columns[column]} holds nothing to compare it with.`);
  const name = [...w.table.texts[column]].filter(([, x]) => key(x) === key(cell)).map(([text]) => text).sort((x, y) => (x < y ? -1 : 1))[0], rival = (top ? most : least)(others), ok = top ? own.cmp(rival) > 0 : own.cmp(rival) < 0;
  const ahead = check(`${how} for ${name}`, top ? "ahead of all others" : "behind all others", `${w.show(own, c, how === "average")}, and the next has ${w.show(rival, c, how === "average")}`, ok);
  if (blank.length && (c !== null || own.minus(rival).abs().cmp(q(blank.length)) <= 0)) throw new CannotShow(`Row ${blank[0].number} has no ${w.table.columns[column]}, and could change this.`);
  if (c === null && !n && !common) inMoneyToo(w, s, ok, (size) => [...by].every(([k, rows]) => k === key(cell) || (top ? size(mine).cmp(size(rows)) > 0 : size(mine).cmp(size(rows)) < 0)));
  return reading(mine, [ahead, n && w.compare(`${how} for ${name}`, n, own, c, how === "average")], n && exact(n) && how !== "average" && { ...s, label: `${s.label} of ${name}`, about: [...s.about, column] }, c !== null);
}
form("every|each {s:one} was [{v:verb}] within {k:count} day|days after a|an {t:one}", (w, { s, k, t }) => {
  if (k.op !== "=" || w.frame) throw new CannotShow("Say the number of days without more or less, and without a period in front.");
  w.dated(s, true);
  w.dated(t, true);
  const rows = w.rows(s), days = new Set(w.rows(t).map((r) => w.day(r))), reach = Math.min(Number(k.num.value.n), 3650);
  const all = rows.filter((r) => { const d = w.dayOf(r); for (let n = 1; n <= reach; n++) if (days.has(d - n)) return false; return true; }), late = all[0];
  if (late && all.every((r) => days.has(w.dayOf(r)))) throw new CannotShow(`Row ${late.number} is from the same day as one of these, and the days do not say which came first.`);
  const others = w.rows(t);
  w.table.columns.forEach((column, i) => { // a refund within 14 days after a purchase: after any, or after its own?
    const ties = new Set(others.map((r) => r.cells[i]).filter(Boolean)), own = rows.filter((r) => r.cells[i]);
    if (s.word.about.includes(i) || t.word.about.includes(i) || i === w.words.when || ties.size < 2 || !own.some((r) => ties.has(r.cells[i]))) return;
    const kept = own.every((r) => others.some((x) => r.cells[i] === x.cells[i] && w.dayOf(r) - w.dayOf(x) >= 1 && w.dayOf(r) - w.dayOf(x) <= Number(k.num.value.n)));
    if (w.table.kinds[i] !== "date" && w.table.looks[i].places === 0 && kept !== !late) throw new CannotShow(`After any ${t.word.one}, or after the one with the same ${column}? The two do not say the same.`);
  });
  w.trace.after = t.word.one;
  return reading(rows, [check(`${t.label} 1 to ${told(k)} days before each ${s.label}`, "always", late ? `not for row ${late.number}` : "always", !late)]);
});
form("the [{n:count}] {s:set} was|were [{v:verb}] on {k:count} different days", (w, { n, s, k, v }) => {
  w.dated({ ...s, verb: v || s.verb });
  const rows = w.rows(s), days = new Set(rows.map((r) => w.dayOf(r)));
  return reading(rows, [n ? countOf(rows, s, n) : asMany(rows, s), check(`different days of ${s.label}`, told(k), String(days.size), fits(k, q(days.size)))], n && exact(n) && s);
});
form("the {c:numcol} was {x:num} at the end of {d:when}", (w, { c, x, d }) => {
  const ordered = w.inOrder(c);
  if (w.frame || !w.covers || !ordered.length) throw new CannotShow("This needs a table in the order of its dates, and no period in front.");
  const oneADay = new Set(ordered.map(([day]) => day)).size === ordered.length && ordered.some(([day]) => day === d);
  if (!w.runsOn(c) && !(some(w.table.nouns[c], STATES) && oneADay)) throw new CannotShow(`${w.table.columns[c]} does not move with other columns, as a balance does, and says something about its own rows only.`);
  const upto = ordered.filter(([day]) => day <= d).map(([, r]) => r);
  if (!upto.length || d > w.covers[1]) throw new CannotShow(`The table does not reach ${sayDay(d)}.`);
  const last = w.dayOf(upto.at(-1)), ofDay = ordered.filter(([day]) => day === last).map(([, r]) => r);
  w.trace.ends = ofDay.length > 1;
  if (ofDay.length > 1 && !w.follows(c)) throw new CannotShow(`${w.table.columns[c]} does not follow from row to row in this table, so nobody can say which row of ${sayDay(last)} was the last.`);
  w.trace.spoke.add(c);
  w.trace.between.add(c);
  return reading(upto.slice(-1), [w.compare(`${w.table.columns[c]} at the end of ${sayDay(d)}`, x, upto.at(-1).values[c].value, c)]);
});
form("the {c:numcol} was never {x:cmp}", (w, { c, x }) => {
  const rows = w.rows(everyRow(w)).filter((r) => r.values[c] !== null), problem = w.unitProblem(x, c) || w.twoWays(c);
  if (problem) throw new CannotShow(problem);
  w.noGaps(c, w.rows(everyRow(w)));
  w.numbers(c, rows);
  if (!rows.length && w.frame) throw new CannotShow("No row is from that time.");
  stillSo(w, c, (v) => fits(x, v));
  w.trace.between.add(c);
  const hit = rows.find((r) => fits(x, r.values[c].value));
  return reading(rows, [check(`${w.table.columns[c]} ${told(x)}`, "never", hit ? `${w.show(hit.values[c].value, c)} in row ${hit.number}` : "never", !hit)]);
});
form("there were {n:count} different {c:col} values [among {s:set}]", (w, { n, c, s }) => different(w, n, c, s, `${w.table.columns[c]} values`));
form("there were {n:count} different {t:thing} [among {s:set}] [among the {s:set}]", (w, { n, t, s }) => { w.trace.named.set(t[1], t[0]); return different(w, n, t[1], s, t[0].name); });
function different(w, n, c, s, what) {
  if (w.table.lists[c]) throw new CannotShow(several(w.table.columns[c], w.table.lists[c]));
  const rows = w.rows(s ?? everyRow(w)).filter((r) => r.cells[c]), kind = w.table.kinds[c], values = new Set(rows.map((r) => (kind === "text" ? key(wordsOf(r.cells[c])) : kind === "number" ? `${r.values[c].value.n}/${r.values[c].value.d}` : r.values[c]))).size; // 5 and 5.00 are one
  w.trace.texts.add(c);
  return { ...reading(rows, [check(`different ${what}`, told(n), String(values), fits(n, q(values)))]), rows: [] };
}

const RESERVED = new Set([
  ...FORMS.flatMap((f) => f.parts.flat()).filter((p) => !p.startsWith("{")).flatMap((p) => p.match(/[a-z]+/g) ?? []), ...Object.values(CHOICES).flatMap((c) => c.split(" ")), ...OPS.flatMap(([p]) => p.split(" ")),
  ...SPELLED.keys(), ...Object.keys(TIMES), ...MONTHS.keys(), ..."percent with whose had is through between before not without except other never about and but as many some few several any both half".split(" ")]);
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
  const answer = (status, why, r = { checks: [], rows: [], told: [] }) => ({ text, start, end: start + text.length, status, why, checks: r.checks, rows: unique(r.rows.map((x) => x.number)).sort((a, b) => a - b), told: status === "PROVEN" ? r.told : [], traces: status === "PERSON" ? [] : traces }), traces = [];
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
      Object.assign(world, { frame, doubt: "", trace: newTrace() });
      try {
        readings.push(f.meaning(world, env));
        traces.push(world.trace);
        if (world.doubt && readings.at(-1).checks.every((c) => c.ok)) throw new CannotShow(world.doubt);
      } catch (why) { if (!(why instanceof CannotShow)) throw why; problem = why.message; } finally { world.frame = null; }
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
  if (proven[0]) {
    const vague = readings[0].checks.filter((c) => /^(?:over|under|at|about) /.test(c.said) && c.found !== "1").map((c) => `${c.what}: ${c.found}`);
    return answer("PROVEN", `The table shows it.${vague.length ? ` Exactly: ${vague.join("; ")}.` : ""}`, readings[0]);
  }
  return answer("WRONG", readings[0].checks.filter((c) => !c.ok).map((c) => `${c.what.slice(0, 1).toUpperCase()}${c.what.slice(1)}: ${c.found}${c.said ? `, not ${c.said}` : ""}.`).join(" "), readings[0]);
}

// ── Judging a report ───────────────────────────────────────────────────────────────────────────────────────────────

const ANSWERS = /[\u221a\u2611\u2612\u2705\u2713-\u2718\u274c\u274e\u{1f5f4}-\u{1f5f9}]/u; // marks that would look like an answer of this program
const ABBREVIATIONS = setOf("mr mrs ms dr st no vs inc ltd co corp jr sr etc approx e.g i.e u.s");
const FIRMS = setOf("inc ltd co corp jr sr etc"); // behind these a sentence can also be over
const OPENERS = setOf("the there a an every each no none of by in on between from before after all one two three four five six seven eight nine ten eleven twelve this that these it we");
const WORDS_TITLE = /^#{0,6}\s*\**(?:the )?(?:words|definitions|what the words mean)\**:?$/i;

export function splitReport(text) {
  const pieces = [], words = [];
  let inWords = false, begun = -1, at = 0;
  const close = (end) => { if (begun >= 0) for (const [a, b] of sentencesIn(text, begun, end)) pieces.push([a, b, false]); begun = -1; };
  for (const line of text.match(/[^\n]*\n|[^\n]+$/g) ?? []) {
    const bare = line.trim(), title = /^\s*#{1,6}\s+/.exec(line), bullet = /^\s*(?:[-*•]|[0-9]{1,3}[.)])\s+/.exec(line), opens = WORDS_TITLE.test(bare);
    if (!bare || title || bullet || opens || (inWords && bare.includes(":"))) close(at);
    if (opens) inWords = true;
    else if (title) { inWords = false; pieces.push([at + title[0].length, at + line.trimEnd().length, true]); }
    else if (bare && inWords && bare.includes(":")) words.push(bullet ? line.slice(bullet[0].length).trim() : bare);
    else if (bare) { if (begun < 0) begun = at + (bullet ? bullet[0].length : line.length - line.trimStart().length); }
    at += line.length;
  }
  close(text.length);
  return { pieces: pieces.filter(([a, b]) => wordsOf(text.slice(a, b)).length), words }; // a line of dashes says nothing
}

function* sentencesIn(text, start, end) {
  let begin = start;
  const body = text.slice(start, end);
  for (const m of body.matchAll(/[.!?]["')*]*(?=\s|$)/g)) {
    const stop = start + m.index + m[0].length;
    const before = new RegExp(`[${W}.]+$`, "u").exec(text.slice(begin, start + m.index)), after = /^\s+(\S)/u.exec(text.slice(stop, end)), word = (before?.[0] ?? "").toLowerCase();
    const opener = /^\s+([A-Z][a-z]*)(?![\p{L}\p{N}_])/u.exec(text.slice(stop, end)), over = FIRMS.has(word) && opener && OPENERS.has(opener[1].toLowerCase());
    if (m[0][0] === "." && after && !over && (ABBREVIATIONS.has(word) || /^[a-z]$/.test(word) || (after[1] !== after[1].toUpperCase() && after[1] === after[1].toLowerCase()))) continue;
    yield [begin, stop];
    begin = stop + (after ? after[0].length - after[1].length : 0);
  }
  if (text.slice(begin, end).trim()) yield [begin, begin + text.slice(begin, end).trimEnd().length];
}

/** What the words say about the table itself, as they say it. */
export const settingsIn = (lines) => lines.filter((x) => ["covers", "currency", "dates", "numbers", "empty", "rows", "not rows"].includes(plain(same(x).split(":")[0])) || /:\s*each different /i.test(x)).map((x) => x.trim());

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
  const mark = ANSWERS.exec(report);
  if (mark) throw new CannotRead(`The report itself holds "${mark[0]}". Take it out: here such a mark is the answer of the program.`);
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
  const { by, left, kinds, silent } = theOtherWay(world, sentences), size = world.table.rows.length;
  const count = (status) => sentences.filter((s) => s.status === status).length;
  return {
    version: VERSION, counts: { PROVEN: count("PROVEN"), WRONG: count("WRONG"), PERSON: count("PERSON") }, rows: size, rows_accounted_for: size - left.reduce((n, g) => n + g.rows.length, 0), by, left_out: left, kinds, silent,
    sentences: sentences.map(({ told: _, traces: __, ...s }) => s), words: world.words.names.filter((x) => x.line).map((x) => defined(world, x)), titles: sentences.filter((s) => s.status === "HEADING").map((s) => s.text), settings: settingsIn(lines), notes: [...world.table.notes, ...doubles(world.table), ...aboutTime(world)], premises: premises(world, sentences), table: world.table,
  };
}

function defined(w, word) {
  w.trace = newTrace(); // what is worked out here belongs to no sentence
  const rows = w.table.rows.filter((r) => holds(word, r) === true), oneSum = word.amount !== null && !w.table.unclear[word.amount] && unique(rows.map((r) => w.table.money.get(r.number))).length < 2;
  const known = oneSum ? w.numbers(word.amount, rows.filter((r) => r.values[word.amount] !== null), word.sign) : [];
  const texts = w.table.kinds.flatMap((k, i) => (k === "text" ? [i] : [])), sought = texts.filter((i) => word.seeks.some(([k]) => k === i)), widest = (from, size) => from.reduce((a, b) => (size(b) > size(a) ? b : a));
  // what the condition found, all of it when there is not much: "Diabetes; Family history of diabetes; Mother had diabetes"
  const text = sought.length ? widest(sought, (i) => new Set(rows.map((r) => r.cells[i])).size) : texts.length ? widest(texts, (i) => w.table.texts[i].size) : null, different = text === null ? [] : unique(rows.map((r) => r.cells[text]).filter(Boolean));
  return { name: word.name, line: word.line, rows: rows.length, total: oneSum ? w.show(sum(known), word.amount) : "", examples: different.length <= 8 ? different : [...different.slice(0, 6), `and ${comma(different.length - 6)} more`], near: nearMisses(w, word), own: ownWords(w, word.name), undone: undone(w, word, rows), also: oneSum && w.words.money.has(word.amount) ? alsoIn(w, word, rows) : [] };
}
/** Texts of some of its rows that speak of something undone: CASH DEPOSIT REVERSAL. */
function undone(w, word, rows) {
  const own = new Set(wordsOf(word.name)), found = w.table.kinds.flatMap((k, i) => (k === "text" ? unique(rows.map((r) => r.cells[i]).filter(Boolean)).filter((text) => w.table.texts[i].get(text).some((x) => UNDONE.has(x) && !own.has(x))).map((text) => [text, rows.filter((r) => r.cells[i] === text).length]) : []));
  const last = new Map(found);
  return [...last.values()].reduce((a, b) => a + b, 0) < rows.length ? [...last.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).slice(0, 3) : [];
}
/** Other columns of money in which these rows have amounts: "Goods cost: $4,667.00". */
const alsoIn = (w, word, rows) => (rows.length ? [...w.words.money].sort((a, b) => a - b).filter((i) => i !== word.amount && !some(w.table.nouns[i], STATES) && !some(w.table.nouns[i], RATES) && rows.every((r) => r.values[i] !== null)).slice(0, 3).map((i) => `${w.table.columns[i]}: ${w.show(sum(rows.map((r) => r.values[i].value)), i)}`) : []);

const stems = (words) => new Set([...words].map(singular));
/** What the writer added: words of a name that neither its rows nor the names of the columns have. */
function ownWords(w, name, itself = true) { // itself: also the word that the report has for all rows
  const used = stems(w.table.nouns.flatMap((x) => [...x])), held = w.held.get(name), rows = w.table.rows.filter((r) => held.has(r.number));
  w.table.kinds.forEach((k, i) => { if (k === "text") for (const text of new Set(rows.map((r) => r.cells[i]).filter(Boolean))) for (const x of w.table.texts[i].get(text)) used.add(singular(x)); });
  const rowsAre = new Set(w.words.names.filter((x) => !x.tests.length).map((x) => x.name)); // "test runs", where the report calls all rows runs
  return wordsOf(name).filter((x) => !used.has(singular(x)) && !LINKS.has(singular(x)) && singular(x) !== "out" && !(rowsAre.has(x) && (x !== name || !itself) && name.endsWith(x)));
}

const and = (names, last = "and") => (names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} ${last} ${names.at(-1)}`);

/** Everything that the marks take for granted, and that no cell of the table says.
 *
 * To count rows is to take one row for one thing. To choose them by a day is to take that day for theirs. To add them up is to
 * hold that they are amounts of one kind. Each thing that the judge can do has its line here, so that the list is complete, and
 * the table's own answer stands beside it where it has one: twelve rows are not twelve patients when "Ana Ruiz" stands in three
 * of them. Whether a line is so, only somebody who knows the table can say. */
export function premises(w, sentences) {
  const t = w.table, { when } = w.words, found = new Map(), said = [], columns = t.columns.map((_, i) => i);
  const rests = (n, kind, id = "", ...words) => {
    const k = `${kind}${JOIN}${id}`;
    if (!found.has(k)) found.set(k, { kind, id, words: new Map(), numbers: new Set() });
    for (const x of words) found.get(k).words.set(x.name, x);
    found.get(k).numbers.add(n);
  };
  const has = (kind, id = "") => found.get(`${kind}${JOIN}${id}`);
  // "new" patients, where the word holds any row and no cell says that they are new
  const added = new Set(w.words.names.filter((x) => x.line && !x.tests.length && ownWords(w, x.name).some((y) => singular(y) !== x.one.split(" ").at(-1))).map((x) => x.name));
  const ownName = new Set(w.words.names.filter((x) => isItsOwn(t, x) && !added.has(x.name)).map((x) => x.name)), blank = new Set(columns.filter((i) => t.rows.some((r) => !r.cells[i]))), few = columns.map((i) => kindsOf(t, i)), each = new Set(), zeros = new Set(columns.filter((i) => t.kinds[i] === "number" && t.rows.some((r) => r.values[i] && r.values[i].value.n === 0n)));
  const spokenSo = new Set(w.words.names.flatMap((x) => [...x.verbs].filter((v) => !ALWAYS.includes(v) && saysSo(t, w.held.get(x.name), v)).map((v) => x.name + JOIN + v))), body = sentences.filter((s) => s.status !== "HEADING");
  body.forEach((s, at) => {
    for (const trace of s.traces) {
      const n = at + 1;
      rests(n, "all");
      for (const [word, verb, timed] of trace.sets) {
        const own = word !== w.words.every, done = verb === "made" ? "" : verb;
        if (own) rests(n, "one", "", word);
        if (timed && when !== null) rests(n, "day", done, ...(own ? [word] : []));
        if (own && !["", "recorded", "listed"].includes(done) && !spokenSo.has(word.name + JOIN + verb)) rests(n, "did", verb, word);
      }
      const used = new Set([...trace.called, ...trace.sets.map(([x]) => x.name)]);
      for (const word of w.words.names) if (used.has(word.name)) for (const i of unique(word.seeks.map(([i]) => i)).sort((a, b) => a - b)) {
        if (blank.has(i)) rests(n, "blank", i, word);
        rests(n, "rest", i, word);
      }
      for (const word of w.words.names) if (used.has(word.name) && word.limits.length) rests(n, "limit", word.name, word);
      for (const i of new Set([...trace.spoke, ...trace.lows, ...trace.sets.flatMap(([, , , about]) => [...about]), ...(when !== null && trace.sets.some(([, , timed]) => timed) ? [when] : [])])) if (t.settled[i]) rests(n, "read", i);
      if (/(?<![\p{L}\p{N}_])Q[1-4](?![\p{L}\p{N}_])/iu.test(s.text) && trace.sets.some(([, , timed]) => timed)) rests(n, "quarter");
      if (trace.ends || s.text.includes("at the end of")) rests(n, "ends");
      if (trace.after) rests(n, "after", trace.after);
      if (trace.each.size) { rests(n, "each"); for (const i of trace.each) each.add(i); }
      for (const i of [...trace.spoke].sort((a, b) => a - b)) {
        const words = w.words.names.filter((x) => trace.amounts.has(x.name) && x.amount === i && !namesIt(t, i, x));
        rests(n, words.length ? "much" : "column", i, ...words);
        if (trace.summed.has(i)) rests(n, "sum", i);
      }
      const rank = [...trace.ranked].filter((i) => !t.looks[i].places && !w.words.money.has(i) && new Set(t.rows.map((r) => r.cells[i])).size <= 10 && !some(t.nouns[i], LENGTHS) && !some(t.nouns[i], QUANTITY));
      const real = [...trace.lows].filter((i) => !w.words.money.has(i) || trace.each.has(i) || zeros.has(i)); // amounts of money are seldom 99 for "no answer", but often 0
      const numbersUsed = unique([...trace.exact, ...trace.spoke]), sixty = new Q(6n, 10n), rest = (v) => v.minus(q(v.n >= 0n ? v.n / v.d : -((-v.n + v.d - 1n) / v.d)));
      const same = numbersUsed.filter((i) => !some(t.nouns[i], MONEY) && !w.unit(i) && oneNumber(t, i).length), clock = numbersUsed.filter((i) => some(t.nouns[i], LENGTHS) && t.looks[i].places === 2 && t.rows.every((r) => !r.values[i] || rest(r.values[i].value).cmp(sixty) < 0));
      for (const [kind, set] of [["least", [...trace.least]], ["same", same], ["clock", clock], ["real", real], ["rank", rank], ["none", [...trace.none]], ["apart", [...trace.texts]], ["picked", [...trace.picked].filter((i) => !trace.texts.has(i))], ["between", [...trace.between]]]) for (const i of set.sort((a, b) => a - b)) rests(n, kind, i, ...(kind === "apart" && trace.named.has(i) ? [trace.named.get(i)] : []));
    }
  });
  const plainDay = has("day"), fuller = plainDay?.words.size ? [...found.values()].filter((f) => f.kind === "day" && f.id && [...plainDay.words.keys()].every((x) => f.words.has(x))).sort((a, b) => (a.id < b.id ? -1 : 1))[0] : null;
  if (fuller) { for (const n of plainDay.numbers) fuller.numbers.add(n); found.delete(`day${JOIN}`); } // "the day of the visits" is said by "the day when the visits were held"
  const spoken = new Set(body.flatMap((s) => s.traces.flatMap((x) => [...x.spoke, ...x.texts, ...x.sets.flatMap(([, , , about]) => [...about])]))), free = columns.filter((i) => !spoken.has(i) && i !== when);
  // the columns that these words are not made of, also when the report speaks of them elsewhere
  const beside = (words) => { const sought = [...words.values()].map((x) => new Set(x.seeks.map(([i]) => i))), madeOf = new Set([...(sought[0] ?? [])].filter((i) => sought.every((s) => s.has(i)))); return columns.filter((i) => i !== when && !madeOf.has(i)); };
  const fates = (words, only = false) => differ(t, beside(words).filter((i) => some(t.nouns[i], FATES) || (free.includes(i) && !only))); // what became of the rows, and what the report passes over
  const names = (kind, id = "", without = []) => [...(has(kind, id)?.words.keys() ?? [])].filter((x) => !without.includes(x)), wordOf = (name) => w.words.names.find((x) => x.name === name);
  const countable = (all) => { const some = all.filter((x) => !["in", "out"].includes(x.one.split(" ").at(-1))); return some.length ? some : all; }; // one row is one deposit or wire, and nobody says "one money in"
  const noun = (x) => (x.one === x.name || ["in", "out"].includes(x.one.split(" ").at(-1)) || added.has(x.name) ? x.one : x.one.split(" ").at(-1)); // "deposit" for a cash deposit, but "money in" as it is, and "new patient" when nothing says that they are new
  const add = (numbers, says, ...shown) => said.push({ says, shown: shown.filter(Boolean).join(" "), sentences: [...numbers].sort((a, b) => a - b) });
  const above = t.notes.filter((n) => n.includes(" stands above the table: ") || n.includes(" is said to be no record: ")).join(" "), alike = new Map(); // columns that only have to be in dollars, or can be added up, share a line
  const alone = [], order = ["all", "one", "each", "blank", "none", "rest", "limit", "read", "day", "quarter", "did", "after", "much", "column", "same", "clock", "real", "rank", "apart", "picked", "least", "between", "ends", "sum"], number = (id) => (typeof id === "number" ? id : 0);
  const amountsToo = new Set([...RATES, ...STATES]), done = [...found.values()].some((f) => (f.kind === "did" || f.kind === "day") && f.id);
  for (const { kind, id, words, numbers } of [...found.values()].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind) || number(a.id) - number(b.id) || (String(a.id) < String(b.id) ? -1 : 1))) {
    const column = typeof id === "number" ? `"${t.columns[id]}"` : "", day = when === null ? "" : `"${t.columns[when]}"`;
    if (kind === "all") add(numbers, `What the table says is right and up to date. Nothing stands in it twice or by mistake, and nothing is missing${w.covers ? `, from ${sayDay(w.covers[0])} to ${sayDay(w.covers[1])}. What was before or after, it does not say` : ""}.`, above, numbersMissing(t), nearlyTwice(t), jumps(w), hole(w));
    else if (kind === "each") { const wide = columns.find((i) => t.kinds[i] === "number" && !each.has(i) && !marks(t, i)); add(numbers, `Every row counts once and for the same in ${and([...each].sort((a, b) => a - b).map((i) => `"${t.columns[i]}"`))}${[...each].some((i) => t.kinds[i] === "number") ? ", and a plain average of it means something" : ""}.`, wide === undefined ? "" : reach(t, wide), again(t, columns.filter((i) => i !== when && !each.has(i))), differ(t, free.filter((i) => !each.has(i)))); }
    else if (kind === "rest") {
      const held = new Set([...words.keys()].flatMap((x) => [...w.held.get(x)])), kinds = new Set(few[id].values()).size, named = kinds > 1 && kinds <= 6 ? few[id] : namesOf(t, id), inside = new Set([...named].filter(([n]) => held.has(n)).map(([, x]) => x));
      const rest = unique([...named.values()]).filter((x) => x !== "(empty)" && !inside.has(x)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)), cut = (x) => ([...x].length <= 60 ? x : `${[...x].slice(0, 57).join("")}...`);
      const many = [...(rest.length <= 10 ? rest : rest.slice(0, 8)).map((x) => `"${cut(x)}"`), ...(rest.length > 10 ? [`one of ${comma(rest.length - 8)} others`] : [])];
      if (rest.length) add(numbers, `What says ${and(many, "or")} in ${column} is not one of the ${and(names(kind, id), "or")}.`);
    } else if (kind === "limit") {
      const limits = [...words.values()].flatMap((x) => x.limits);
      add(numbers, `The ${id} are those of which ${and(unique(limits.map(([i]) => i)).map((i) => `"${t.columns[i]}" ${and(limits.filter(([k]) => k === i).map(([, how]) => how))}`))}, and no others.`);
    } else if (kind === "read") add(numbers, `In ${column}, ${t.settled[id]}`);
    else if (kind === "least") add(numbers, `Every one that there is stands in ${column}, also one that had none.`);
    else if (kind === "same") add(numbers, `${oneNumber(t, id).join(" and ")} are the same number in ${column}, and not two names.`);
    else if (kind === "clock") add(numbers, `In ${column}, 1.30 is one and three tenths, and not 1 hour and 30 minutes.`);
    else if (kind === "quarter") add(numbers, "Quarters are those of the calendar: Q1 is January to March.");
    else if (kind === "ends") add(numbers, "The rows of one day stand in the order in which things happened, and the last one says how the day ended.");
    else if (kind === "after") add(numbers, `"After" means after any ${id}, by the calendar and not by the clock. Whether the two belong together is not said.`, differ(t, free));
    else if (kind === "rank") add(numbers, `A larger number in ${column} means more, or higher.`, reach(t, id));
    else if (kind === "one") {
      const part = inPart(t, beside(words)), fate = [fates(words, true), part].filter(Boolean).join(" "), unsure = [...words.values()].filter((x) => !ownName.has(x.name)), things = unique(countable([...words.values()]).map(noun)), rest = beside(words);
      // that one row is one order the table shows itself when no Order ID comes twice, but not that a failed payment is one
      if (things.length) add(numbers, unsure.length ? `One row is one ${and(things, "or")}, and each of them counts, whatever became of it.` : `Each ${and(things, "or")} counts, whatever became of it.`, ...(unsure.length ? [t.columns.flatMap((c, i) => (unsure.some((x) => nameWords(c).some((y) => singular(y) === x.one.split(" ").at(-1))) ? [namesIn(t, i, false)] : [])).filter(Boolean).join(" "), again(t, rest, stems(things.map((x) => x.split(" ").at(-1)))), severalIn(w, free), fates(words), part] : [fate]), remarks(t, free));
    } else if (kind === "none") add(numbers, `An empty ${column} means that there is none.`, `It is empty in ${comma(t.rows.filter((r) => !r.cells[id]).length)} of ${comma(t.rows.length)} rows.`);
    else if (kind === "blank") add(numbers, `An empty ${column} means that a row is not one of the ${and(names(kind, id), "or")}.`, `It is empty in ${comma(t.rows.filter((r) => !r.cells[id]).length)} of ${comma(t.rows.length)} rows.`);
    else if (kind === "real") { const low = t.rows.filter((r) => r.values[id] && r.values[id].value.n === 0n); add(numbers, `Every number in ${column} is a real one, and none stands for a missing answer.`, reach(t, id), !low.length ? "" : `It is 0 in row ${low[0].number}${low.length > 1 ? ` and ${comma(low.length - 1)} more` : ""}.`); }
    else if (kind === "day") {
      const other = otherDays(t, beside(words));
      // that an Order Date is the day of the orders needs no word, unless there is also a Ship Date. That it is the day of the returned orders does
      const sure = [...words.values()].filter((x) => !id && !other && !x.tests.length && t.nouns[when].has(singular(x.one.split(" ").at(-1)))).map((x) => x.name), of = and(names(kind, id, sure)) || (sure.length ? "" : "every row");
      if (of) add(numbers, id ? `${day} is the day when the ${of} were ${id}.` : `${day} is the day of ${of === "every row" ? "" : "the "}${of}.`, other, id ? fates(words, true) || fates(words) : "");
    } else if (kind === "did") {
      const left = names(kind, id, names("day", id)), rows = new Set(left.flatMap((x) => [...w.held.get(x)])), differs = fates(words, true) || fates(words); // "is the day when they were sent" says that they were
      if (left.length) add(numbers, `The ${and(left)} were ${id}, all ${comma(rows.size)} of them.`, differs);
    } else if (kind === "much" || kind === "column") {
      const unit = w.unit(id), given = t.looks[id].unit, all = countable([...words.values()]); // a sign in the cells, and not only in the name: "Budget (T€)" is in thousands
      const what = all.length < 5 ? all.map((x) => x.one) : unique(all.map(noun)), one = !unit && !given && !some(t.nouns[id], UNITS) && !(w.words.money.has(id) && w.words.currency); // "Consumption kWh" and "Wait (min)" name their unit, and "Glucose" does not
      const inUnit = unit && !given ? `is in ${unit}` : one ? "has one unit in all rows" : "", sums = has("sum", id) ? "can be added up" : "";
      if (kind === "much") {
        const others = free.filter((i) => w.words.money.has(i)).map((i) => t.columns[i]);
        add(numbers, `${column} is what each ${and(what, "or")} comes to${unit && !given ? `, in ${unit}` : one ? ", in one unit" : ""}${sums ? ", and can be added up" : ""}.`, others.length ? `There is also ${and(others)}.` : "", severalIn(w, free, amountsToo), inUnit ? inUnits(t, free) : "", inUnit ? above : "");
      } else if ((inUnit || sums) && !has("much", id)) { const k = inUnit + JOIN + sums; if (!alike.has(k)) alike.set(k, { inUnit, sums, same: [] }); alike.get(k).same.push(id); }
    }
    else if (kind === "apart" && words.size) for (const x of words.values()) add(numbers, t.kinds[id] === "text" ? `Names in ${column} are always written the same way, and one name is one ${x.one}.` : `One value of ${column} is one ${x.one}.`, namesIn(t, id));
    else if (kind === "apart" || kind === "picked") alone.push(id);
    else if (kind === "between") add(numbers, `Between two rows, ${column} was not higher or lower than they say, and it is always the ${column} of the same thing.`, differ(t, beside(words)));
  }
  if (alone.length) {
    const ids = alone.sort((a, b) => a - b);
    add(new Set(ids.flatMap((i) => ["apart", "picked"].flatMap((k) => [...(has(k, i)?.numbers ?? [])]))), `Names in ${and(ids.map((i) => `"${t.columns[i]}"`))} are always written the same way, one name is one thing, and it belongs to its row in the way the report says.`, ...ids.map((i) => namesIn(t, i, has("apart", i) !== undefined)));
  }
  for (const { inUnit, sums, same } of alike.values()) {
    const unit = same.length > 1 ? inUnit.replace("is in", "are in").replace("has", "have") : inUnit;
    add(new Set(same.flatMap((i) => [...has("column", i).numbers])), `${and(same.map((i) => `"${t.columns[i]}"`))} ${and([unit, sums].filter(Boolean))}.`, sums ? severalIn(w, free, amountsToo) : "", inUnit ? inUnits(t, free) : "", inUnit ? above : "");
  }
  return said;
}

/** Whether the table itself shows that one row is one of them: by a column that is named for them and never says the same twice. */
const isItsOwn = (t, word) => t.columns.some((column, i) => {
  const thing = nameWords(column).filter((x) => !IDS.has(x));
  const numbered = t.kinds[i] === "number" ? marks(t, i) : nameWords(column).some((x) => IDS.has(x)) || t.rows.every((r) => digit(r.cells[i])); // a name can be written two ways
  return thing.length > 0 && numbered && t.kinds[i] !== "date" && singular(thing.at(-1)) === word.one.split(" ").at(-1) && t.rows.every((r) => r.cells[i]) && new Set(t.rows.map((r) => r.cells[i])).size === t.rows.length;
});
/** Whether a column of numbers is named for these rows, as Wait (min) is for waits. */
const namesIt = (t, i, word) => t.nouns[i].has(singular(word.one.split(" ").at(-1)));
/** Whether the numbers of a column only tell things apart, as 44120 does for a patient, or 1, 2, 3 for the orders. */
function marks(t, i) {
  if (t.kinds[i] !== "number" || t.looks[i].places) return false;
  const cells = t.rows.map((r) => r.cells[i]).filter(Boolean), values = t.rows.filter((r) => r.values[i]).map((r) => r.values[i].value);
  const code = new Set(cells.map((c) => [...c].length)).size === 1 && [...cells[0]].length > 3 && cells.every((c) => /^[0-9]+$/.test(c)) && new Set(cells).size < cells.length && values.some((v) => v.n % 10n !== 0n || v.d !== 1n);
  return some(t.nouns[i], IDS) || code || (values.length > 3 && values.every((v, k) => !k || values[k - 1].cmp(v) < 0) && values.at(-1).minus(values[0]).cmp(q(2 * values.length)) <= 0);
}
/** Invoices 1041 to 1050 without 1044: the plainest sign that a row is missing. */
function numbersMissing(t) {
  for (const [i, column] of t.columns.entries()) {
    const cells = t.rows.map((r) => /^(.*?)([0-9]{1,15})$/.exec(r.cells[i])).filter(Boolean), numbers = new Set(cells.map((m) => +m[2]));
    if (t.kinds[i] === "date" || t.looks[i].places || cells.length !== t.rows.length || numbers.size !== cells.length || numbers.size < 5 || new Set(cells.map((m) => m[1])).size !== 1) continue;
    const low = [...numbers].reduce((a, b) => Math.min(a, b)), high = [...numbers].reduce((a, b) => Math.max(a, b)), gone = [];
    if (high - low < 2 * numbers.size) for (let n = low; n <= high; n++) if (!numbers.has(n)) gone.push(n);
    if (gone.length && 3 * gone.length <= numbers.size) return `${column} goes from ${low} to ${high}, without ${and([...gone.slice(0, 4).map(String), ...(gone.length > 4 ? [`${gone.length - 4} more`] : [])])}.`;
  }
  return "";
}
/** The same bill under two numbers: rows that differ in nothing but what tells every row apart. */
function nearlyTwice(t) {
  const apart = t.kinds.flatMap((k, i) => (k !== "date" && new Set(t.rows.map((r) => r.cells[i])).size === t.rows.length && (marks(t, i) || some(t.nouns[i], IDS) || (k === "text" && t.rows.every((r) => digit(r.cells[i])))) ? [i] : [])), first = new Map();
  if (!apart.length || t.columns.length - apart.length < 3) return "";
  for (const r of t.rows) { const rest = r.cells.filter((_, i) => !apart.includes(i)).join(JOIN); if (first.has(rest)) return `Rows ${first.get(rest)} and ${r.number} differ in nothing but ${and(apart.map((i) => t.columns[i]))}.`; first.set(rest, r.number); }
  return "";
}
/** A balance that changes by more than its rows say: something in between is not in the file. */
function jumps(w) {
  const t = w.table;
  if (w.words.when === null || t.unclear[w.words.when] || t.rows.length > 20_000) return "";
  for (const [i, column] of t.columns.entries()) if (t.kinds[i] === "number" && some(t.nouns[i], STATES) && w.runsOn(i)) {
    const odd = t.rows.find((r) => r.values[i] !== null && !w.runsOn(i, [r]));
    if (odd) return `In row ${odd.number}, ${column} does not change as the row says.`;
  }
  return "";
}
/** Days in the middle of a daily log for which there is no row. */
function hole(w) {
  const { when } = w.words, days = when === null || w.table.unclear[when] ? [] : unique(w.table.rows.map((r) => r.values[when]).filter((d) => d !== null)).sort((a, b) => a - b), gaps = days.slice(1).map((d, k) => [d - days[k], days[k]]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  if (gaps.length < 7 || gaps.at(-1)[0] < 4 || gaps.at(-1)[0] < 2 * gaps.at(-2)[0]) return "";
  return `There is no row between ${sayDay(gaps.at(-1)[1])} and ${sayDay(gaps.at(-1)[1] + gaps.at(-1)[0])}, and nowhere else are there more than ${gaps.at(-2)[0]} days between two.`;
}
const countEach = (list) => { const n = new Map(); for (const x of list) n.set(x, (n.get(x) ?? 0) + 1); return n; };
const bySize = (n) => [...n].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
/** A name that stands in several rows, in the column that comes closest to one for each row: "Ana Ruiz" among many. */
function again(t, free, things = new Set()) { // where most texts say what the row is, as CASH DEPOSIT STATION PLAZA does for deposits, that they come again is no reason to doubt
  let best = null;
  for (const i of free) {
    const cells = t.kinds[i] === "text" || marks(t, i) ? countEach(t.rows.map((r) => r.cells[i]).filter(Boolean)) : new Map(), all = [...cells.values()].reduce((a, b) => a + b, 0);
    if (t.kinds[i] === "text" && cells.size && 2 * [...cells.keys()].filter((c) => t.texts[i].get(c).some((x) => things.has(singular(x)))).length >= cells.size) continue;
    if ((marks(t, i) || /\p{L}/u.test([...cells.keys()].join(""))) && cells.size > 6 && cells.size < all && all <= 4 * cells.size && (!best || cells.size > best.size)) { const [name, times] = [...cells].reduce((a, b) => (b[1] > a[1] ? b : a)); best = { size: cells.size, column: t.columns[i], name, times }; }
  }
  return best ? `${best.column} "${best.name}" stands in ${best.times} rows.` : "";
}
/** What somebody wrote by hand about a row, the odd one first: "nobody home - went back", among parcels that were signed for. */
function remarks(t, free) {
  for (const i of free) {
    const own = t.rows.map((r) => r.cells[i]).filter(Boolean);
    if (t.kinds[i] !== "text" || !some(t.nouns[i], REMARKS) || !own.length) continue;
    const told = differ(t, [i]);
    if (told) return told;
    const begins = (x) => t.texts[i].get(x)[0] ?? "", often = countEach(own.map(begins)), odd = unique(own).sort((a, b) => often.get(begins(a)) - often.get(begins(b)));
    return `${t.columns[i]} says ${and([...odd.slice(0, 3).map((x) => `"${[...x].slice(0, 60).join("")}"`), ...(odd.length > 3 ? [`${comma(odd.length - 3)} other things`] : [])])}.`;
  }
  return "";
}
/** A column that may say that one row stands for several: Party size, or How many. */
function severalIn(w, free, never = new Set([...LENGTHS, ...RATES, ...STATES])) {
  const t = w.table;
  for (const i of free) if (t.kinds[i] === "number" && !w.words.money.has(i) && !marks(t, i) && !some(t.nouns[i], never)) {
    const r = t.rows.find((x) => x.values[i] && x.values[i].value.cmp(q(1)) > 0);
    if (r) return `${t.columns[i]} says ${r.cells[i]} in row ${r.number}.`;
  }
  return "";
}
/** How the rows differ in what the report never says: "Status says Settled (3), Overdue (2) and Open (1)". */
function differ(t, free) {
  const said = [];
  for (const i of free) {
    const cells = t.kinds[i] === "text" || marks(t, i) ? countEach(t.rows.map((r) => r.cells[i] || "(empty)")) : new Map(), kinds = cells.size <= 6 ? cells : countEach(kindsOf(t, i).values());
    if (kinds.size > 1 && kinds.size <= 6 && kinds.size < t.rows.length) said.push([some(t.nouns[i], FATES) ? 0 : 1, -kinds.size, i, `${t.columns[i]} says ${and(bySize(kinds).map(([k, n]) => `${k} (${comma(n)})`))}.`]);
  }
  return said.sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]).slice(0, 4).map((x) => x[3]).join(" ");
}
/** What speaks against taking one day for the whole of it: another date, or a number of nights. */
function otherDays(t, free) {
  const others = free.filter((i) => t.kinds[i] === "date").map((i) => t.columns[i]), said = others.length ? [`There is also ${and(others)}.`] : [];
  for (const i of free) if (t.kinds[i] === "number" && some(t.nouns[i], setOf("night day week month year duration term"))) {
    const r = t.rows.find((x) => x.values[i] && x.values[i].value.cmp(q(1)) > 0);
    if (r) return [...said, `${t.columns[i]} says ${r.cells[i]} in row ${r.number}.`].join(" ");
  }
  return said.join(" ");
}
/** A date that only some rows have: seven employees, and three of them left. */
function inPart(t, free) {
  const parts = free.filter((i) => t.kinds[i] === "date").map((i) => [i, t.rows.filter((r) => r.cells[i]).length]).filter(([, n]) => n > 0 && n < t.rows.length).map(([i, n]) => `${t.columns[i]} is filled in ${comma(n)} of ${comma(t.rows.length)} rows`);
  return parts.length ? `${and(parts)}.` : "";
}
/** A column that says in what the numbers are: "Units says mmol/L (3) and mg/dL (2)". */
const inUnits = (t, free) => differ(t, free.filter((i) => some(t.nouns[i], setOf("unit per currency ccy uom measure"))));
/** Two texts of a column that are one number: 1.1 and 1.10, or 44 and 0044. */
function oneNumber(t, i) {
  const first = new Map();
  if (t.kinds[i] === "number") for (const r of t.rows) if (r.values[i]) { const { n, d } = r.values[i].value, k = `${n}/${d}`; if (!first.has(k)) first.set(k, r.cells[i]); else if (first.get(k) !== r.cells[i]) return [first.get(k), r.cells[i]]; }
  return [];
}
/** The names of a column when they are few, or else those that look like one another: "Ana Ruiz, A. Ruiz and Anna Ruiz". */
function namesIn(t, i, every = true) {
  const texts = t.kinds[i] === "text" ? [...t.texts[i].keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)) : [], shared = new Map(), said = (names) => `"${t.columns[i]}" has ${and(names)}.`;
  if (every && texts.length > 1 && texts.length <= 8) return said(texts);
  if (texts.length <= 5_000) for (const text of texts) { const words = t.texts[i].get(text); if (words.length < 4) for (const x of new Set(words)) if ([...x].length > 2 && !digit(x)) shared.set(x, [...(shared.get(x) ?? []), text]); }
  const pairs = texts.slice(1).map((b, k) => [texts[k], b]).filter(([a, b]) => [...a].length > 1 && t.texts[i].get(b).length < 4 && b.toLowerCase().startsWith(a.toLowerCase()));
  const groups = [...shared.values(), ...pairs].filter((names) => names.length > 1 && names.length < 5 && new Set(names.map((x) => key(t.texts[i].get(x).filter((y) => !digit(y))))).size > 1); // check 3111 and check 3115 are two
  return [...new Map(groups.map((names) => [names.join(JOIN), names])).values()].slice(0, 3).map(said).join(" ");
}
/** From where to where the values of a column go. */
function reach(t, i) {
  const rows = t.rows.filter((r) => r.values[i] !== null), less = (a, b) => (t.kinds[i] === "number" ? a.values[i].value.cmp(b.values[i].value) < 0 : a.values[i] < b.values[i]);
  return `${t.columns[i]} goes from ${rows.reduce((a, b) => (less(b, a) ? b : a)).cells[i]} to ${rows.reduce((a, b) => (less(a, b) ? b : a)).cells[i]}.`;
}

/** Rows that say the same, and numbers of one thing that come twice. With one of them too many, every count and sum is wrong. */
export function doubles(t) {
  const said = [], again = (rows, of) => { const first = new Map(), twice = []; for (const r of rows) { const k = of(r); if (first.has(k)) twice.push([r, first.get(k)]); else first.set(k, r.number); } return [twice, first.size]; };
  const [twice] = again(t.rows, (r) => r.cells.join(JOIN));
  if (twice.length) said.push(`Rows ${twice[0][1]} and ${twice[0][0].number} are the same in every cell${twice.length > 1 ? `, and so are ${twice.length - 1} more` : ""}. Nobody can tell from the table whether that was one thing or two.`);
  t.columns.forEach((column, i) => {
    if (!some(t.nouns[i], setOf("id no nr number ref reference"))) return;
    const own = t.rows.filter((r) => r.cells[i]), [more, different] = again(own, (r) => r.cells[i]);
    if (more.length && 5 * different >= 4 * own.length) said.push(`${column} ${more[0][0].cells[i]} stands in rows ${more[0][1]} and ${more[0][0].number}${more.length > 1 ? `, and ${more.length - 1} more come again` : ""}.`);
  });
  return said;
}

/** That the table covers more than its rows show is said by the report, so the rows are shown beside it. */
export function aboutTime(w) {
  const { covers, when } = w.words, days = covers && when !== null && !w.table.unclear[when] ? unique(w.table.rows.map((r) => r.values[when]).filter((d) => d !== null)).sort((a, b) => a - b) : [];
  if (!days.length || (covers[0] === days[0] && covers[1] === days.at(-1))) return [];
  const beyond = Math.max(days[0] - covers[0], covers[1] - days.at(-1)), gap = days.reduce((most, d, i) => (i ? Math.max(most, d - days[i - 1]) : most), 0);
  return [`The report says that the table covers ${sayDay(covers[0])} to ${sayDay(covers[1])}. Its rows are from ${sayDay(days[0])} to ${sayDay(days.at(-1))}.`
    + (beyond > gap ? ` That leaves ${beyond} days without a row, and nowhere else are there more than ${gap} between two rows. Ask whether the file is complete.` : "")];
}

/** Texts that are not counted although they hold the same letters or the name: CASHIERS CHECK for CASH. */
function nearMisses(w, word) {
  if (w.table.rows.length > 20_000) return [];
  const own = w.held.get(word.name), rows = w.table.rows.filter((r) => own.has(r.number)), others = w.table.rows.filter((r) => !own.has(r.number)), texts = w.table.kinds.flatMap((k, i) => (k === "text" ? [i] : [])), missed = new Map();
  const miss = (i, text) => missed.set(i + JOIN + text, [i, text]);
  for (const [i, run] of word.seeks) if (!digit(run[0][0])) for (const r of others) if ((w.table.texts[i].get(r.cells[i]) ?? []).join("").includes(run.join(""))) miss(i, r.cells[i]);
  for (const [i, called] of calledSo(word, w.table, texts)) for (const r of others) if (called.has(r.cells[i])) miss(i, r.cells[i]);
  return unique([...missed.values()].map(([i, text]) => text + (rows.some((r) => r.cells[i] === text) ? ` (${others.filter((r) => r.cells[i] === text).length} more)` : ""))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).slice(0, 3);
}

/** Every row against the sentences: which rows no sentence tells, and what the large parts of the table are called in its own words and in the report. */
export function theOtherWay(w, sentences) {
  const { table } = w, told = sentences.filter((s) => s.status !== "HEADING").flatMap((s, n) => s.told.map((t) => [n + 1, t])), traces = sentences.filter((s) => s.status === "PROVEN").flatMap((s) => s.traces), timed = traces.some((x) => x.sets.some(([, , chosen]) => chosen));
  const kinds = table.columns.map((_, i) => kindsOf(table, i)), many = kinds.map((k) => new Set(k.values()).size);
  const covered = new Set(), spoken = many.map(() => 0), mentioned = new Set([...told.flatMap(([, t]) => [...t.by]), ...traces.flatMap((x) => [...x.spoke, ...x.texts, ...x.sets.flatMap(([, , , about]) => [...about])])]), clear = many.map(() => []);
  const sets = [...told.map(([, x]) => [x.by, x.rows.map((r) => r.number)]), ...traces.flatMap((x) => x.sets).map(([, , , about, rows]) => [about, rows])], groupsOf = kinds.map((k) => [...grouped(k).values()]);
  for (const [n, t] of told) {
    const own = new Set(t.rows.map((r) => r.number));
    many.forEach((size, i) => { // "receipts" by the column Paid in, and the table calls the same rows Income
      if (size > 1 && !t.by.has(i) && groupsOf[i].some((rows) => sameRows(rows, own))) { for (const x of own) covered.add(x); spoken[i] += own.size; clear[i].push([n, t]); }
    });
    if (Math.max(0, ...many) < 2) for (const r of t.rows) covered.add(r.number); // nothing divides the rows, so to count them all is all there is to say
    for (const i of t.by) {
      const few = kinds[i].size ? new Set(t.rows.map((r) => kinds[i].get(r.number))).size <= Math.min(3, many[i] - 1) : table.kinds[i] === "text" && 2 * t.rows.length <= table.rows.length;
      if (few) { for (const r of t.rows) covered.add(r.number); spoken[i] += t.rows.length; clear[i].push([n, t]); }
    }
  }
  let by = null;
  many.forEach((n, i) => { if (n > 1 && (by === null || spoken[i] > spoken[by] || (spoken[i] === spoken[by] && n > many[by]))) by = i; });
  const groups = new Map();
  for (const r of table.rows) if (!covered.has(r.number)) { const kind = by === null ? "rows" : kinds[by].get(r.number); if (!groups.has(kind)) groups.set(kind, []); groups.get(kind).push(r.number); }
  const left = [...groups].map(([label, rows]) => ({ label, rows })).sort((a, b) => b.rows.length - a.rows.length || (a.label < b.label ? -1 : a.label > b.label ? 1 : 0));
  const order = many.flatMap((n, i) => (n > 1 ? [i] : [])).sort((a, b) => (a !== by) - (b !== by) || a - b);
  const listed = order.flatMap((i) => largeKinds(w, i, kinds[i], clear[i], traces.flatMap((x) => x.sets).filter(([, , , about]) => about.has(i)).map(([, , , , rows]) => rows)));
  const silent = table.columns.flatMap((column, i) => {
    const part = mentioned.has(i), holds_ = i === w.words.when && timed ? "" : !part ? holdsOf(w, i) : untoldIn(w, i, sets);
    return holds_ ? [{ column, holds: holds_, part }] : [];
  });
  table.columns.forEach((column, i) => {
    const told_ = mentioned.has(i), hidden = new Set(told_ ? listed.filter((k) => k.column === column && !k.sentence).map((k) => k.label) : []); // when the wires are not told at all, nobody asks for their names
    const { large, rest } = unnamed(w, i, kinds[i], sets, new Set([...kinds[i]].filter(([, kind]) => hidden.has(kind)).map(([n]) => n)));
    listed.push(...(told_ ? large : large.filter((k) => k.passed && k.share.length))); // of a column that is never spoken of the list below says what it holds
    if (rest && told_) silent.push({ column, holds: rest, part: true });
  });
  return { by: by === null ? "" : table.columns[by], left, kinds: listed, silent };
}

/** The rows of each kind or name. */
function grouped(kindOf) {
  const groups = new Map();
  for (const [n, kind] of kindOf) { if (!groups.has(kind)) groups.set(kind, []); groups.get(kind).push(n); }
  return groups;
}
const sameRows = (rows, set) => rows.length === set.size && rows.every((n) => set.has(n));
/** The columns whose numbers only tell the rows apart, such as the number of an invoice. */
const tellsApart = (t) => (t.tellsApart ??= new Set(t.columns.flatMap((_, k) => (marks(t, k) ? [k] : []))));
/** The columns of money, and those of times and lengths that the words use, with what each row says there. */
const sizesIn = ({ table: t, words }) => new Map(t.kinds.flatMap((k, i) => (k === "number" && !some(t.nouns[i], STATES) && !some(t.nouns[i], RATES) && !tellsApart(t).has(i) && (words.money.has(i) || (some(t.nouns[i], LENGTHS) && words.names.some((x) => x.amount === i)))
  ? [[i, new Map(t.rows.filter((r) => r.values[i] !== null).map((r) => [r.number, r.values[i].value.abs()]))]] : [])));

/** Whom or what the report does not name, where a column holds more names than kinds: that wires went out is told, and not to whom.
 *  A name is told by a sentence about its rows alone. Those with a tenth of the money, or a quarter of the rows where there is no
 *  money, are shown one by one. The smaller ones are counted, with what they come to together, or named when they are few and have no kinds. */
function unnamed(w, i, kindOf, sets, untold) {
  const t = w.table, groups = grouped(namesOf(t, i)), kinds = [...grouped(kindOf).values()];
  if (groups.size < 2) return { large: [], rest: "" };
  const named = sets.filter(([, rows]) => rows.length).map(([by, rows]) => [by.has(i), new Set(rows)]);
  const left = [...groups].filter(([, rows]) => { const own = new Set(rows); return !kinds.some((x) => sameRows(x, own)) && !rows.every((n) => untold.has(n)) && !named.some(([mine, told]) => (mine || told.size === own.size) && [...told].every((n) => own.has(n))); });
  const sizes = [...sizesIn(w)].map(([c, values]) => [c, values, sum([...values.values()])]).filter(([, , whole]) => whole.n);
  const part = (rows, values, whole) => sum(rows.map((n) => values.get(n) ?? ZERO)).over(whole);
  const shares = (rows) => sizes.map(([c, values, whole]) => [c, part(rows, values, whole)]).sort((a, b) => b[1].cmp(a[1]) || a[0] - b[0]).slice(0, 2).filter(([, x]) => x.n).map(([c, x]) => `${say(rounded(x.times(HUNDRED), 0))}% of ${t.columns[c]}`);
  const much = new Map(left.map(([name, rows]) => [name, sizes.length ? sizes.map(([, values, whole]) => part(rows, values, whole)).reduce((a, b) => (b.cmp(a) > 0 ? b : a)) : new Q(BigInt(rows.length), BigInt(t.rows.length))]));
  const large = left.filter(([name]) => much.get(name).times(q(sizes.length ? 10 : 4)).cmp(q(1)) >= 0).sort((a, b) => much.get(b[0]).cmp(much.get(a[0])) || (a[0] < b[0] ? -1 : 1)), small = left.filter((x) => !large.includes(x)), rows = small.flatMap(([, x]) => x);
  const rest = !small.length ? "" : !kinds.length && groups.size <= 20 ? and(small.sort((a, b) => b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1)).map(([name, x]) => `${name} (${comma(x.length)})`))
    : `${comma(small.length)} smaller name${small.length === 1 ? "" : "s"} with ${and(shares(rows)) || `${comma(rows.length)} rows`}`;
  return { large: large.map(([name, x]) => ({ column: t.columns[i], label: name, rows: x.length, share: shares(x), called: "", same: false, added: [], whole: false, among: [], much: false, sentence: 0, passed: much.get(name).times(q(4)).cmp(q(1)) >= 0, large: true, name: true })), rest };
}

const withoutFigures = (text) => text.split(/\s+/).filter((x) => x && !digit(x)).join(" ");
/** The name in every row by this column: its text without the words that hold figures, so that WIRE ORDELL SRL REF 4417 and
 *  REF 9023 are one. Nothing when most of its texts are figures. */
export function namesOf(t, column) {
  if (t.kinds[column] === "number" && tellsApart(t).has(column) && !some(t.nouns[column], setOf("year month quarter week day"))) { // customer 1044, in three rows
    const own = t.rows.filter((r) => r.cells[column]);
    return new Set(own.map((r) => r.cells[column])).size < own.length ? new Map(own.map((r) => [r.number, `${t.columns[column]} ${r.cells[column]}`])) : new Map();
  }
  if (t.kinds[column] !== "text") return new Map();
  const names = new Map([...t.texts[column].keys()].map((text) => [text, withoutFigures(text)])), first = new Map();
  if (2 * [...names.values()].filter(Boolean).length < names.size) return new Map();
  for (const [text, name] of names) if (!first.has(plain(name || text))) first.set(plain(name || text), name || text);
  return new Map(t.rows.filter((r) => r.cells[column]).map((r) => [r.number, first.get(plain(names.get(r.cells[column]) || r.cells[column]))]));
}

/** The kinds that hold a quarter of the rows, or a tenth of a column of amounts. */
function largeKinds(w, column, kindOf, told, met) {
  const { table, words } = w, groups = new Map(), found = [];
  for (const r of table.rows) { const kind = kindOf.get(r.number); if (!groups.has(kind)) groups.set(kind, []); groups.get(kind).push(r); }
  const amounts = [...sizesIn(w).keys()];
  const size = (rows, i) => sum(rows.filter((r) => r.values[i] !== null).map((r) => r.values[i].value.abs())), whole = new Map(amounts.map((i) => [i, size(table.rows, i)]));
  const held = [...told.map(([, t]) => t.rows.map((r) => r.number)), ...met].map((rows) => new Set(rows.map((n) => kindOf.get(n)))).filter((s) => s.size < groups.size), alone = new Set(held.filter((s) => s.size === 1).flatMap((s) => [...s]));
  // told, but not when it only hides in a wider group ("all but children") whose others have sentences of their own
  const spoken = new Set(held.flatMap((s) => [...s].filter((x) => s.size === 1 || [...s].some((y) => y !== x && !alone.has(y))))), filled = table.rows.length - (groups.get("(empty)")?.length ?? 0), byItself = new Set(told.filter(([, t]) => t.by.has(column)).map(([, t]) => new Set(t.rows.map((r) => kindOf.get(r.number)))).filter((s) => s.size === 1).flatMap((s) => [...s]));
  const elsewhere = new Set(told.filter(([, t]) => !t.by.has(column)).map(([, t]) => kindOf.get(t.rows[0].number)).filter((x) => !byItself.has(x))), through = 2 * [...groups].reduce((n, [label, rows]) => n + (spoken.has(label) && label !== "(empty)" ? rows.length : 0), 0) >= filled;
  for (const [label, rows] of [...groups].sort((a, b) => b[1].length - a[1].length || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    const own = new Set(rows.map((r) => r.number)), parts = amounts.map((i) => [i, size(rows, i)]).filter(([i, part]) => part.n && whole.get(i).n);
    if (4 * rows.length < (label === "(empty)" ? table.rows.length : filled) && !parts.some(([i, part]) => part.times(q(10)).cmp(whole.get(i)) >= 0) && ((spoken.has(label) && !elsewhere.has(label)) || label === "(empty)")) continue;
    const mine = stems(wordsOf(label)), named = (t) => { const its = stems(wordsOf(`${t.name} ${t.said}`)); return [...mine].every((x) => its.has(x)); };
    const sets = told.map(([n, t]) => ({ n, t, held: new Set(t.rows.map((r) => r.number)) })).filter((x) => [...x.held].some((k) => own.has(k)));
    for (const x of sets) { x.same = named(x.t); x.both = [...x.held].filter((k) => own.has(k)).length; }
    // by its own name first, then the sentence that tells most of it with the fewest others
    const best = sets.sort((a, b) => b.same - a.same || b.both - a.both || a.held.size - b.held.size || a.n - b.n)[0];
    const counted = new Set(sets.filter((x) => x.t.much && x.both === x.held.size).flatMap((x) => [...x.held])), paid = parts.some(([i]) => words.money.has(i));
    found.push({ column: table.columns[column], label, rows: rows.length, share: parts.map(([i, part]) => `${say(rounded(part.over(whole.get(i)).times(HUNDRED), 0))}% of ${table.columns[i]}`), called: best?.t.name ?? "", same: best?.same ?? false, added: best ? ownWords(w, best.t.name, false) : [], whole: best?.both === rows.length,
      among: best ? unique([...best.held].map((k) => kindOf.get(k))).filter((k) => k !== label).sort((a, b) => (a < b ? -1 : 1)) : [], much: !paid || [...own].every((k) => counted.has(k)), sentence: best?.n ?? 0, passed: through && !spoken.has(label) && label !== "(empty)",
      large: 4 * rows.length >= (label === "(empty)" ? table.rows.length : filled) || parts.some(([i, part]) => part.times(q(10)).cmp(whole.get(i)) >= 0), name: false });
  }
  return found;
}

/** What the report passes over in a column of numbers that it speaks of: Severity 5. */
function untoldIn(w, i, sets) {
  const t = w.table, cells = new Set(t.rows.map((r) => r.cells[i]).filter(Boolean)), own = sets.filter(([by, rows]) => by.has(i) && rows.length < t.rows.length).map(([, rows]) => rows);
  if (!own.length || t.kinds[i] !== "number" || t.looks[i].places || cells.size < 2 || cells.size > 10) return "";
  const spoken = new Set(own.flat());
  return and(bySize(countEach(t.rows.filter((r) => r.cells[i] && !spoken.has(r.number)).map((r) => r.cells[i]))).map(([k, n]) => `${k} (${comma(n)})`));
}
/** What stands in a column of which the report never speaks. Nothing, when it only gives every row a name of its own. */
function holdsOf(w, i) {
  const t = w.table, filled = t.rows.filter((r) => r.cells[i]), numbers = t.kinds[i] === "number" ? namesOf(t, i) : new Map(); // customer 1044, in three rows
  if (!filled.length) return "nothing";
  const each = t.kinds[i] === "text" && new Set(filled.map((r) => r.cells[i])).size === t.rows.length; // an Order ID, or notes, which can hold anything
  if ((marks(t, i) && !numbers.size) || (each && filled.reduce((n, r) => n + t.texts[i].get(r.cells[i]).length, 0) < 3 * filled.length)) return "";
  const inSome = filled.length < t.rows.length ? `, in ${comma(filled.length)} of ${comma(t.rows.length)} rows` : "";
  if (t.kinds[i] !== "text" && !numbers.size) return reach(t, i).split(" goes from ")[1].replace(/\.+$/, "") + inSome;
  const kinds = kindsOf(t, i), shown = bySize(countEach(filled.map((r) => (numbers.size ? numbers : kinds).get(r.number) ?? r.cells[i])));
  const by = [...grouped(new Map(filled.map((r) => [r.number, numbers.get(r.number) ?? r.cells[i]])))], parts = [...sizesIn(w)].filter(([c]) => w.words.money.has(c)).flatMap(([c, values]) => {
    const whole = sum([...values.values()]);
    return whole.n ? by.map(([name, rows]) => [sum(rows.map((n) => values.get(n) ?? ZERO)).over(whole), name, c]) : [];
  });
  const [share, most, c] = parts.sort((a, b) => b[0].cmp(a[0]) || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) || a[2] - b[2])[0] ?? [ZERO, "", 0];
  const much = share.times(q(10)).cmp(q(1)) >= 0 ? `, and "${most}" has ${say(rounded(share.times(HUNDRED), 0))}% of ${t.columns[c]}` : "";
  if (shown.length <= 20 && !each) return and(shown.map(([k, n]) => `${k} (${comma(n)})`)) + (shown.length > 2 && share.times(q(4)).cmp(q(1)) >= 0 ? much : "") + inSome;
  return `${comma(shown.length)} different ones, such as ${and(shown.slice(0, 3).map(([k, n]) => `${k} (${comma(n)})`))}${much}${inSome}`;
}

function kindsOf(table, column) {
  if (table.kinds[column] !== "text") return new Map();
  const short = table.texts[column].size <= 12 && [...table.texts[column].values()].every((words) => words.length <= 4); // "Left before seen" as it is
  const kinds = new Map([...table.texts[column].keys()].map((text) => [text, short ? text : (text.match(/[\p{L}\p{Nl}\p{No}]+/gu) ?? []).slice(0, 2).join(" ") || text]));
  const names = new Map([...kinds.values()].map((kind) => [plain(kind), kind])), whole = new Map();
  if (names.size > Math.max(2, Math.min(20, Math.floor(table.rows.length / 2)))) return new Map();
  for (const [text, kind] of kinds) { const k = plain(kind), name = withoutFigures(text); if (!whole.has(k)) whole.set(k, new Map()); whole.get(k).set(plain(name), name); }
  if (!short) for (const [kind, held] of whole) { const [name] = held.values(), words = name.split(/\s+/).filter(Boolean).length; if (held.size === 1 && words > 0 && words <= 6) names.set(kind, name); } // all of its name when the kind has only one
  return new Map(table.rows.map((r) => [r.number, r.cells[column] ? names.get(plain(kinds.get(r.cells[column]))) : "(empty)"]));
}
