// What the reader sees. It asks the judge above and shows the answer; it decides nothing itself.

const DATA = JSON.parse(document.getElementById("data").textContent);
const SITE = DATA.site === true;
const $ = (id) => document.getElementById(id);
const MARK = { PROVEN: "✓", WRONG: "✗", PERSON: "?", HEADING: "?", UNREAD: "!" }, NAMED = { PROVEN: "proven", WRONG: "wrong", PERSON: "for you to judge", HEADING: "not checked", UNREAD: "nobody has checked this" }, PENCIL = { PROVEN: "proven", WRONG: "wrong", PERSON: "person", HEADING: "person", UNREAD: "wrong" };
const MOST_ROWS = 400;

/** An element with its text and children. Text always goes in as text, never as HTML. */
function make(tag, attributes = {}, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else if (value !== null && value !== false) el.setAttribute(name, value === true ? "" : value);
  }
  el.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}
/** A sentence that looks like a fact and could not be read is no matter of judgement: it may be wrong. The same as in writing.py. */
const looksOf = (s) => (s.status === "PERSON" && (/[0-9]/.test(s.text) || !/^(This is not in the language|It stops too early)/.test(s.why)) ? "UNREAD" : s.status);
/** What is said to a writer, for a reader. */
const readable = (why) => why.replace(/^This is not in the language from (.+) on\./, "The program cannot read it from $1 on.").replace(/^This is not in the language\./, "The program cannot read it.");
/** How many sentences the program could read, and of how many. When it read none, it cannot say what the report leaves out. */
const readOf = () => { const all = (state.result?.sentences ?? []).filter((s) => s.status !== "HEADING"); return [all.filter((s) => s.status !== "PERSON").length, all.length]; };
const plural = (n, one, many = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

// ── What is being looked at ────────────────────────────────────────────────────────────────────────────────────────

const state = { report: "", table: "", words: "", name: "", world: null, known: new Map(), result: null, chosen: -1, settled: new Set(), agreed: new Set(), trouble: "" };

function open(item) {
  let report = item.report;
  try { report = readReport(report); } catch { /* judgeAll says why */ }
  Object.assign(state, { report, table: item.table, words: item.words ?? "", name: item.name, world: null, known: new Map(), chosen: -1, settled: new Set(), agreed: new Set() });
  judgeAll();
  drawAll();
}

/** Judges the whole report. A sentence that was judged before with the same words and table is not judged again. */
function judgeAll() {
  state.trouble = "";
  try {
    readReport(state.report);
    const { pieces, words } = splitReport(state.report), lines = [...linesOf(state.words), ...words], same = lines.join("\n");
    if (!state.world || state.world.same !== same) { state.world = makeWorld(state.table, lines); state.world.same = same; state.known.clear(); }
    const table = state.world.table;
    const sentences = pieces.map(([start, end, title]) => {
      const text = state.report.slice(start, end);
      if (!state.known.has(text)) state.known.set(text, judgeSentence(state.world, text));
      const found = { ...state.known.get(text), start, end, title };
      return title && found.status === "PERSON" && !/[0-9]/.test(text) && !tokensOf(text).some((t) => SPELLED.has(t.low)) ? { ...found, status: "HEADING" } : found;
    });
    const missing = theOtherWay(state.world, sentences);
    state.result = { sentences, table, missing, words: state.world.words.names.filter((w) => w.line).map((w) => defined(state.world, w)), settings: settingsIn(lines), premises: premises(state.world, sentences), notes: [...table.notes, ...doubles(table), ...aboutTime(state.world)] };
  } catch (problem) {
    if (!(problem instanceof CannotRead)) throw problem;
    state.trouble = problem.message;
    state.result = null;
  }
}

// ── Drawing ────────────────────────────────────────────────────────────────────────────────────────────────────────

function drawAll() { drawReport(); drawTable(); drawRest(); choose(state.chosen, false); }

function drawVerdict() {
  const box = $("verdict");
  if (!state.result) { box.replaceChildren(make("span", { class: "trouble" }, `The check cannot begin. ${state.trouble}`)); return; }
  const { sentences, missing, table, premises: points } = state.result, count = (s) => sentences.filter((x) => looksOf(x) === s).length;
  const left = missing.left.reduce((n, g) => n + g.rows.length, 0), wrong = count("WRONG"), unread = count("UNREAD"), yours = count("PERSON"), titles = count("HEADING"), passed = missing.kinds.filter((k) => k.passed), odd = oddParts().filter(([k]) => !k.passed).length, ifs = points.filter((p) => !state.agreed.has(p.says)).length;
  const toPoints = () => { const box = $(`so${points.findIndex((p) => !state.agreed.has(p.says))}`); box?.scrollIntoView({ block: "center", behavior: "smooth" }); box?.focus({ preventScroll: true }); };
  box.replaceChildren(
    make("span", { class: "proven" }, make("b", {}, `✓ ${plural(count("PROVEN"), "sentence")}`), " proven", ifs ? make("span", { class: "person" }, ", ", make("button", { class: "link", type: "button", onclick: toPoints }, `if ${plural(ifs, "point")} ${ifs === 1 ? "is" : "are"} so`)) : ""),
    make("span", { class: wrong ? "wrong" : "quiet" }, make("b", {}, `✗ ${wrong}`), " wrong"),
    ...(unread ? [make("span", { class: "wrong" }, make("b", {}, `! ${unread}`), " that nobody has checked")] : []),
    make("span", { class: yours ? "person" : "quiet" }, make("b", {}, `? ${yours}`), ` for you to judge${titles ? `, and ${titles === 1 ? "the title" : `${titles} titles`}` : ""}`),
    ...(!readOf()[0] ? [] : [make("span", { class: left ? "wrong" : "proven" }, left ? make("b", {}, `${plural(left, "row")} left out`) : make("b", {}, `All ${plural(table.rows.length, "row")}`), left ? ` of ${table.rows.length.toLocaleString("en-US")}` : " accounted for")]),
    ...(passed.length ? [make("span", { class: "wrong" }, make("b", {}, and([...passed.slice(0, 3).map((k) => (k.name && k.share.length ? `${k.label} (${k.share[0]})` : k.label)), ...(passed.length > 3 ? [`${passed.length - 3} more`] : [])])), passed.every((k) => k.name) ? " not named" : " not told")] : []),
    ...(odd ? [make("span", { class: "person" }, make("b", {}, `? ${plural(odd, "part")}`), " of the table to look at")] : []));
}

/** Sentences that stand in one paragraph, in the order of the report. */
function blocks() {
  const out = [];
  let end = 0;
  state.result.sentences.forEach((s, i) => {
    const between = state.report.slice(end, s.start), bullet = /(?:^|\n)\s*(?:[-*•]|[0-9]{1,3}[.)])\s+$/.test(between);
    if (!out.length || s.title || bullet || out.at(-1).kind === "h3" || /\n\s*\n/.test(between)) out.push({ kind: s.title ? "h3" : bullet ? "li" : "p", items: [] });
    out.at(-1).items.push(i);
    end = s.end;
  });
  return out;
}

function drawReport() {
  drawVerdict();
  const box = $("report");
  if (!state.result) { box.replaceChildren(make("p", {}, state.report)); return; }
  const drawn = [];
  strong = false;
  for (const block of blocks()) {
    const inside = block.items.flatMap((i) => [sentenceIn(i), " "]);
    if (block.kind === "li") {
      if (drawn.at(-1)?.tagName !== "UL") drawn.push(make("ul"));
      drawn.at(-1).append(make("li", {}, inside));
    } else drawn.push(make(block.kind, {}, inside));
  }
  box.replaceChildren(...drawn);
  $("hint").textContent = "Click a sentence to see its rows. Change a number in it, and the mark changes as you type.";
}

let strong = false; // bold type can begin in one sentence and end in the next
/** The text with its **bold** parts in bold. The stars stay in it, out of sight, so that the report is not changed. */
function inBold(text) {
  return text.split(/(\*\*|__)/).filter(Boolean).map((part) => {
    if (part === "**" || part === "__") { strong = !strong; return make("span", { hidden: true }, part); }
    return strong ? make("b", {}, part) : part;
  });
}
function sentenceIn(i) {
  const s = state.result.sentences[i], text = make("span", { class: `said ${looksOf(s)}`, contenteditable: "plaintext-only", spellcheck: "false", "data-i": i, role: "textbox", "aria-label": `Sentence, ${NAMED[looksOf(s)] ?? "a title"}` }, inBold(state.report.slice(s.start, s.end)));
  text.addEventListener("focus", () => choose(+text.dataset.i));
  text.addEventListener("dblclick", () => { for (const chosen = getSelection(); /\s$/.test(chosen.toString()); ) chosen.modify("extend", "backward", "character"); }); // Windows takes the space behind a word too
  text.addEventListener("input", () => edited(text));
  text.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === "Escape") { e.preventDefault(); text.blur(); } });
  return [text, markOf(i), whyOf(i)];
}
function markOf(i) {
  const how = looksOf(state.result.sentences[i]);
  return make("button", { class: `mark ${PENCIL[how]}`, type: "button", "data-mark": i, title: NAMED[how], "aria-label": `${NAMED[how]}: show what was compared`, onclick: (e) => choose(+e.currentTarget.dataset.mark) }, MARK[how]);
}
/** Under a wrong sentence what the table shows, and behind a vague one ("over $5,000") the number itself. */
function whyOf(i) {
  const { status, why } = state.result.sentences[i], exactly = why.indexOf("Exactly: ");
  if (status === "WRONG") return make("span", { class: "why", "data-why": i }, why);
  return status === "PROVEN" && exactly >= 0 ? make("span", { class: "why exactly", "data-why": i }, `The table says it more exactly: ${why.slice(exactly + 9)}`) : null;
}

/** Somebody typed into a sentence. The caret stays where it is as long as the number of sentences does. */
function edited(text) {
  const i = +text.dataset.i, s = state.result.sentences[i], before = state.result.sentences.length, caret = getSelection()?.focusOffset ?? 0;
  state.report = state.report.slice(0, s.start) + text.textContent.replace(/\n/g, " ") + state.report.slice(s.end);
  judgeAll();
  if (!state.result || state.result.sentences.length !== before) {
    drawReport();
    const again = document.querySelector(`[data-i="${Math.min(i, (state.result?.sentences.length ?? 1) - 1)}"]`);
    if (again?.firstChild) { again.focus(); getSelection().collapse(again.firstChild, Math.min(caret, again.firstChild.length)); }
  } else {
    drawVerdict();
    const now = state.result.sentences[i];
    text.className = `said now ${looksOf(now)}`;
    document.querySelector(`[data-mark="${i}"]`)?.replaceWith(markOf(i));
    document.querySelector(`[data-why="${i}"]`)?.remove();
    const why = whyOf(i);
    if (why) document.querySelector(`[data-mark="${i}"]`).after(why);
  }
  drawTable();
  drawRest();
  choose(i, false);
}

/** Shows one sentence: what was compared, and its rows. */
function choose(i, scroll = true) {
  state.chosen = i;
  const s = state.result?.sentences[i], slip = $("slip");
  for (const el of document.querySelectorAll(".said.now")) el.classList.remove("now");
  if (!s || s.status === "HEADING") { slip.replaceChildren(make("span", { class: "quiet" }, s ? "Nobody has checked this title. It is for you to judge." : "A tick beside a row means that a proven sentence counts it, adds it up or describes it.")); lightRows([]); return; }
  document.querySelector(`[data-i="${i}"]`)?.classList.add("now");
  slip.replaceChildren(...[s.checks.length
    ? make("table", {}, make("tbody", {}, s.checks.map((c) => make("tr", { class: c.ok ? "" : "wrong" }, make("td", {}, `${c.ok ? "✓" : "✗"} ${c.what}`), make("td", {}, c.ok || !c.said || c.found === c.said ? c.found : `${c.found}, not ${c.said}`)))))
    : [make("p", { class: looksOf(s) === "UNREAD" ? "wrong" : "" }, looksOf(s) === "UNREAD" ? "Nobody has checked this. It may be right or wrong." : "The program could not hold this against the rows. It is for you to judge."), make("p", { class: "quiet" }, readable(s.why))], restsOn(s)].flat().filter(Boolean));
  lightRows(s.rows, scroll);
}

/** The points on which the mark of one sentence rests, without the first, on which all of them do. */
function restsOn(s) {
  const n = state.result.sentences.filter((x) => x.status !== "HEADING").indexOf(s) + 1, own = state.result.premises.slice(1).filter((p) => p.sentences.includes(n));
  return own.length ? make("p", { class: "quiet" }, `It rests on: ${own.map((p) => p.says).join(" ")}`) : null;
}

function lightRows(rows, scroll = false) {
  const wanted = new Set(rows), box = $("scroll");
  if (rows.length && state.result.table.rows.length > MOST_ROWS && !box.querySelector(`[data-row="${rows[0]}"]`)) drawTable(rows);
  let first = null;
  for (const tr of box.querySelectorAll("tbody tr")) {
    const lit = wanted.has(+tr.dataset.row);
    tr.classList.toggle("now", lit);
    if (lit) first ??= tr;
  }
  if (first && scroll) box.scrollTo({ top: first.offsetTop - box.clientHeight / 3, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}

function drawTable(only = null) {
  const box = $("scroll");
  if (!state.result) { box.replaceChildren(); $("missing").replaceChildren(); $("shown").replaceChildren(); return; }
  const { table, missing } = state.result, untold = new Set(missing.left.flatMap((g) => g.rows)), any = readOf()[0] > 0, numeric = table.kinds.map((k) => k === "number");
  const wanted = only ? new Set(only) : null, shown = (wanted ? table.rows.filter((r) => wanted.has(r.number)) : table.rows).slice(0, MOST_ROWS);
  box.replaceChildren(make("table", {},
    make("thead", {}, make("tr", {}, make("th", { class: "n" }, "Row"), make("th", { "aria-label": "Accounted for" }, "✓"), table.columns.map((c, i) => make("th", { class: numeric[i] ? "n" : "" }, c)))),
    make("tbody", {}, shown.map((r) => make("tr", { "data-row": r.number, onclick: () => speaksOf(r.number) }, make("td", {}, String(r.number)),
      make("td", { class: untold.has(r.number) ? "untold" : "told", title: untold.has(r.number) ? "In no proven sentence" : "Accounted for" }, untold.has(r.number) ? (any ? "○" : "") : "✓"), r.cells.map((c, i) => make("td", { class: numeric[i] ? "n" : "" }, c)))))));
  const parts = readOf()[0] ? tableItself() : [];
  if (missing.left.length && readOf()[0]) parts.push(make("div", {}, make("h3", { class: "wrong" }, "What the report leaves out"), make("dl", {}, missing.left.slice(0, 12).flatMap((g) => [make("dt", {}, g.label), make("dd", {}, make("button", { class: "plain", type: "button", onclick: () => { choose(-1); lightRows(g.rows, true); } }, plural(g.rows.length, "row")))]))));
  $("missing").replaceChildren(...parts);
  $("shown").textContent = table.rows.length > shown.length ? `${plural(shown.length, "row")} of ${table.rows.length.toLocaleString("en-US")} are shown. Click a sentence to see its own.` : "";
}

/** What became of a large part of the table in the report, or nothing when it is told in full under its own name. */
function toldAs(k, sentences) {
  if (!k.sentence) return k.name ? "not named" : "not told";
  const said = k.same && !k.added.length ? [] : [`called “${k.called}”${k.same ? ` (the table does not say ${and(k.added)})` : ""}`];
  if (k.among.length) said.push(`together with ${and(k.among)}`);
  if (!k.whole) said.push("only in parts");
  if (!k.much) said.push("without saying how much it comes to");
  if (k.sentence > 9 && 3 * k.sentence > sentences && k.share.some((x) => parseInt(x, 10) >= 50)) said.push(`first told in sentence ${k.sentence} of ${sentences}`);
  return said.join(", ");
}

/** The large parts of the table that the report does not tell in full under their own name. */
function oddParts() {
  const { missing: { kinds: all, silent: columns, by }, sentences } = state.result, kinds = all.filter((k) => k.large || k.sentence), silent = columns.filter((x) => !x.part).map((x) => x.column), n = sentences.filter((s) => s.status !== "HEADING").length;
  return kinds.map((k) => [k, toldAs(k, n)]).filter(([k, odd]) => odd && !silent.includes(k.column) && (k.column === by || !k.sentence || !k.same));
}

/** What the marks take for granted. Only somebody who knows the table can say whether it is so. What the table itself casts doubt
 *  on stands before the report, and the rest after it, where one signs. */
function drawConfirm() {
  const points = (state.result?.premises ?? []).map((p, i) => [p, i]), doubted = points.filter(([p]) => p.shown), other = points.filter(([p]) => !p.shown);
  const list = (some) => make("ul", {}, some.map(([p, i]) => make("li", {}, make("input", { type: "checkbox", id: `so${i}`, checked: state.agreed.has(p.says), onchange: (e) => { if (e.target.checked) state.agreed.add(p.says); else state.agreed.delete(p.says); drawVerdict(); } }),
    make("span", {}, make("label", { for: `so${i}` }, p.says), p.shown ? make("span", { class: "person" }, ` In the table: ${p.shown}`) : null))));
  $("confirm").replaceChildren(...notWrittenForThis(), ...(doubted.length ? [make("h3", { id: "confirm-title" }, "First: is this so?"), make("p", { class: "quiet" }, "The ✓ rest on this, and the table itself gives a reason to ask. Tick what you know to be so."), list(doubted)] : []));
  $("points").replaceChildren(...(points.length ? [make("h3", { id: "points-title" }, doubted.length ? "And is this so?" : "Is this so?"), ...(other.length ? [make("p", { class: "quiet" }, "The ✓ rest on these points too. No cell of the table says them, and no program can know them. Tick what you know to be so."), list(other)] : []),
    make("p", { class: "quiet" }, "A report like last month's? ", make("label", { class: "link", for: "earlier" }, "Open the record you saved then"), ": what you confirmed and has not changed is ticked, and only the rest is new.",
      make("input", { id: "earlier", type: "file", accept: ".txt,text/plain", class: "unseen", onchange: async (e) => { const file = e.target.files?.[0]; if (file) { confirmFrom(await file.text()); drawConfirm(); drawVerdict(); } } }))] : []));
}
/** A report in free prose gets almost no marks. That says nothing against it, and the reader has to know why. */
function notWrittenForThis() {
  const [read, all] = readOf();
  if (4 * read >= all) return [];
  const words = `Say the report below again so that a program can check it. Keep what it says, and leave out what you cannot say in one of the forms. ${DATA.prompt}\n\n${DATA.guide}\n\nTHE TABLE\n\n${state.table.trim()}\n\nTHE REPORT\n\n${state.report.trim()}\n`;
  return [make("div", { class: "note" }, make("p", {}, make("b", {}, `This report was not written for this check. The program could read ${read || "none"} of its ${plural(all, "sentence")}.`), `${read ? " The others" : " They"} may be right or wrong: nobody has checked them. The AI that wrote it can say the same again in sentences that can be checked.`),
    SITE ? make("p", { class: "row" }, make("button", { class: "plain", type: "button", onclick: (e) => navigator.clipboard.writeText(words).then(() => { e.target.textContent = "Copied. Give them to the AI"; }, () => { e.target.textContent = "The browser did not let me copy"; }) }, "Copy the instructions, with this report"), make("span", { class: "quiet" }, "They hold your table too, and that AI will see it.")) : make("p", { class: "quiet" }, "The instructions for its writer: argus-check guide."))];
}
/** Ticks the points that an earlier record confirms word for word, with the same answer of the table. A point that names a time is new every time. */
function confirmFrom(text) {
  const lines = clean(text).split("\n").map((x) => x.trimEnd()), before = new Map();
  lines.forEach((x, i) => { if (x.startsWith("  [x] ")) before.set(x.slice(6), /^ {6}In the table: /.test(lines[i + 1] ?? "") ? lines[i + 1].slice(20) : ""); });
  for (const p of state.result.premises) if (before.get(p.says) === p.shown) state.agreed.add(p.says);
}

/** What the table holds, in its own words, and what the report calls it. The names and sizes are the table's, whatever a writer does. */
function tableItself() {
  const { table, missing } = state.result, { kinds, silent, by } = missing, columns = [...new Set(kinds.map((k) => k.column))], quiet = new Set(silent.filter((x) => !x.part).map((x) => x.column)), lines = [], told = new Map(oddParts());
  const size = (k) => [plural(k.rows, "row"), ...k.share].join(", "), several = columns.length + silent.filter((x) => !columns.includes(x.column)).length > 1, isText = (column) => table.kinds[table.columns.indexOf(column)] === "text";
  const rowsOf = (k) => { const i = table.columns.indexOf(k.column), kind = k.name ? namesOf(table, i) : kindsOf(table, i); return table.rows.filter((r) => kind.get(r.number) === k.label).map((r) => r.number); };
  const named = (k) => make("button", { class: "link", type: "button", onclick: () => { choose(-1); lightRows(rowsOf(k), true); } }, k.label), list = (some, rest) => [...some.map((k) => [named(k), ` (${k.name ? size(k) : plural(k.rows, "row")})`]), ...(rest ? [[rest]] : [])].map((x, i, all) => [!i ? "" : i === all.length - 1 ? " and " : ", ", x]);
  const head = (column) => (several ? make("span", { class: "quiet" }, `${column}: `) : null), row = (column, holds, what, tone) => lines.push(make("tr", {}, make("td", { colspan: 2 }, head(column), holds), make("td", { class: tone }, what)));
  for (const column of columns) {
    const mine = kinds.filter((k) => k.column === column), untold = mine.filter((k) => !k.sentence && k.label !== "(empty)"), rest = silent.find((x) => x.part && x.column === column)?.holds;
    if (quiet.has(column)) { row(column, list(mine), "in no proven sentence", "wrong"); continue; }
    for (const k of mine) if (k.sentence && (told.has(k) || column === by)) lines.push(make("tr", {}, make("td", {}, head(column), named(k)), make("td", {}, size(k)), make("td", { class: told.has(k) ? "person" : "quiet" }, told.get(k) || "told by its own name")));
    if (untold.length || rest) row(column, list(untold, rest), untold.some((k) => !k.name) ? "not told" : "not named", untold.length ? "wrong" : "quiet");
  }
  for (const x of silent) if (!columns.includes(x.column)) row(x.column, x.holds, !x.part ? "in no proven sentence" : isText(x.column) ? "not named" : "not told", x.part && isText(x.column) ? "quiet" : "wrong");
  return lines.length ? [make("div", {}, make("h3", {}, "What the table holds, in its own words"), make("table", { class: "kinds" }, make("tbody", {}, lines)), make("p", { class: "quiet" }, "And what the report calls it. Names and sizes are the table's own, whatever the writer says."))] : [];
}

/** From a row back to the sentences that speak of it. */
function speaksOf(row) {
  const { sentences } = state.result, own = sentences.map((s, i) => [i, s]).filter(([, s]) => s.status === "PROVEN" && s.rows.includes(row)).sort((a, b) => a[1].rows.length - b[1].rows.length);
  if (!own.length) { choose(-1); lightRows([row]); return; }
  choose(own[0][0], false);
  document.querySelector(`[data-i="${own[0][0]}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function drawRest() {
  const r = state.result;
  drawConfirm();
  if (!r) { $("unread").replaceChildren(); $("yours").replaceChildren(); $("words").replaceChildren(); $("record").replaceChildren(); return; }
  $("record").replaceChildren(make("h3", { id: "record-title" }, "When you have judged it"), make("p", { class: "quiet" }, "A record of what the table shows, what you have confirmed and judged, and the names you accept, to keep with your signature."),
    make("p", { class: "row" }, make("button", { class: "solid", type: "button", onclick: async () => save("record.txt", record(await sums()), "text/plain") }, "Save the record")));
  const open = r.sentences.map((s, i) => [i, s]).filter(([, s]) => ["PERSON", "HEADING"].includes(looksOf(s))), unread = r.sentences.map((s, i) => [i, s]).filter(([, s]) => looksOf(s) === "UNREAD");
  $("unread").replaceChildren(...(unread.length ? [make("h3", { id: "unread-title", class: "wrong" }, `Nobody has checked these: ${unread.length}`), make("p", { class: "quiet" }, "They look like facts, and the program could not read them. They may be right or wrong. Check them yourself, or have the writer say them in one of the forms."),
    make("ul", {}, unread.map(([i, s]) => make("li", {}, make("button", { class: "link", type: "button", onclick: () => choose(i) }, state.report.slice(s.start, s.end)), make("span", { class: "quiet" }, ` ${readable(s.why)}`))))] : []));
  $("yours").replaceChildren(...(open.length ? [make("h3", { id: "yours-title", class: "person" }, `For you to judge: ${open.length}`), make("p", { class: "quiet" }, "The program did not hold these against the rows. Tick what you stand by."),
    make("ul", {}, open.map(([i, s]) => { const text = state.report.slice(s.start, s.end); return make("li", {}, make("input", { type: "checkbox", id: `own${i}`, checked: state.settled.has(text), onchange: (e) => (e.target.checked ? state.settled.add(text) : state.settled.delete(text)) }), make("span", {}, make("label", { for: `own${i}` }, text))); }))] : []));
  $("words").replaceChildren(make("h3", { id: "words-title" }, "What the words mean"), make("p", { class: "quiet" }, "The writer of the report chose these names. Check that each is a fair name for its rows: everything above rests on it, and no program can judge it."),
    make("dl", {}, r.words.flatMap((w) => [make("dt", {}, written(w)), make("dd", {}, make("b", {}, `${plural(w.rows, "row")}${w.total ? `, ${w.total}` : ""}`), `: ${w.line.slice(w.line.indexOf(":") + 1).trim()}`, w.examples.length ? make("span", { class: "quiet" }, ` (${w.examples.join("; ")})`) : null,
      w.own.length ? make("span", { class: "person" }, ` The table does not say ${and(w.own.map((x) => `“${x}”`))}.`) : null, w.undone.length ? make("span", { class: "person" }, ` Some of these rows say ${and(w.undone.map((x) => `“${x}”`))}.`) : null, w.also.length ? make("span", { class: "person" }, ` The same rows also have ${and(w.also)}.`) : null, w.near.length ? make("span", { class: "wrong" }, ` Not counted: ${w.near.join("; ")}.`) : null)])),
    ...(r.settings.length ? [make("h3", {}, "What the report says about the table"), make("dl", {}, r.settings.flatMap((l) => { const [name, ...rest] = l.replace(/^\s*[-*•]\s*/, "").split(":"); return [make("dt", {}, name.trim()), make("dd", {}, rest.join(":").trim())]; }))] : []),
    ...r.notes.map((note) => make("p", { class: "quiet" }, note)));
}

/** The name of a word as the report writes it: ATM withdrawals. */
const written = (w) => w.line.slice(0, w.line.indexOf(":")).trim();

/** What somebody takes on by signing: what the table shows, what they have judged themselves, and the names they accept. */
function record(sums = []) {
  const r = state.result, count = (s) => r.sentences.filter((x) => looksOf(x) === s).length, text = (s) => state.report.slice(s.start, s.end).replace(/\s+/g, " ");
  const title = r.sentences.find((s) => s.title), left = r.missing.left.reduce((n, g) => n + g.rows.length, 0), day = new Date();
  const unread = r.sentences.filter((s) => looksOf(s) === "UNREAD").map((s) => `  ${text(s)}`), judged = r.sentences.filter((s) => ["PERSON", "HEADING"].includes(looksOf(s))).map((s) => `  [${state.settled.has(state.report.slice(s.start, s.end)) ? "x" : " "}] ${text(s)}`), wrong = r.sentences.filter((s) => s.status === "WRONG").map((s) => `  ${text(s)}\n      ${s.why}`);
  return [`${title ? `“${text(title)}”` : "A report"}, checked against ${state.name}`, `argus-check ${VERSION}, ${day.getDate()} ${MONTH_NAMES[day.getMonth()]} ${day.getFullYear()}`, ...sums, "",
    `Proven by the table: ${plural(count("PROVEN"), "sentence")}. Wrong: ${count("WRONG")}. ${left ? `Left out: ${plural(left, "row")} of ${r.table.rows.length}.` : `All ${plural(r.table.rows.length, "row")} are accounted for.`}`,
    ...(wrong.length ? ["", "The table shows something else:", ...wrong] : []), ...(unread.length ? ["", "These look like facts, and nobody has checked them:", ...unread] : []), ...(judged.length ? ["", "The program did not check these. I have judged those with an x myself:", ...judged] : []),
    "", "I take these names to be fair for their rows:", ...r.words.map((w) => `  ${written(w)}: ${plural(w.rows, "row")}${w.total ? `, ${w.total}` : ""}`), ...r.settings.map((s) => `  ${s}`),
    ...(r.premises.length ? ["", "All of this rests on the points below. I know those with an x to be so:", ...r.premises.map((p) => `  [${state.agreed.has(p.says) ? "x" : " "}] ${p.says}${p.shown ? `\n      In the table: ${p.shown}` : ""}`)] : []),
    ...(oddParts().length ? ["", "Large parts of the table that the report does not tell in full under their own name:", ...oddParts().map(([k, odd]) => `  ${k.label} (${[plural(k.rows, "row"), ...k.share].join(", ")}): ${odd}`)] : []), "", "Name and date: ____________________", ""].join("\n");
}
/** The fingerprints of both files, where the browser can make them, so that nobody can swap one later. */
async function sums() {
  if (!globalThis.crypto?.subtle) return [];
  const of = async (text) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))].map((b) => b.toString(16).padStart(2, "0")).join("");
  return [`SHA-256 of the report: ${await of(state.report)}`, `SHA-256 of the table:  ${await of(state.table)}`];
}

// ── Around it ──────────────────────────────────────────────────────────────────────────────────────────────────────

const tick = () => { const s = document.createElementNS("http://www.w3.org/2000/svg", "svg"), p = document.createElementNS("http://www.w3.org/2000/svg", "path"); s.setAttribute("viewBox", "0 0 32 32"); s.setAttribute("aria-hidden", "true"); p.setAttribute("d", "M5 17.5l7.5 7.5L27 8"); for (const [k, v] of Object.entries({ fill: "none", stroke: "currentColor", "stroke-width": "4.5", "stroke-linecap": "round", "stroke-linejoin": "round" })) p.setAttribute(k, v); s.append(p); return s; };
const save = (name, text, type) => { const a = make("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5_000); };

function drawFrame() {
  const top = $("top"), brand = make("p", { class: "brand" }, make("span", { class: "proven" }, tick()), "argus-check");
  if (SITE) {
    top.append(brand, make("h1", {}, "Put your name only under what is proven."),
      make("p", { class: "lead" }, "An AI can write a report in a minute. Whoever signs it still has to know that it is true. Here a small program without any AI holds every sentence against the records, and every record against the sentences. What is left for you is what no record can show."),
      make("div", { class: "tabs", role: "group", "aria-label": "Examples" }, DATA.items.map((item, k) => make("button", { type: "button", "aria-pressed": k === 0 ? "true" : "false", onclick: (e) => { for (const b of e.currentTarget.parentNode.children) b.setAttribute("aria-pressed", String(b === e.currentTarget)); $("note").textContent = item.note; open(item); } }, item.label))), make("p", { id: "note", class: "quiet", "aria-live": "polite" }, DATA.items[0].note));
    drawMore();
  } else {
    document.body.classList.add("proof");
    top.append(brand, make("h1", {}, "This report was checked against its table, here in your browser."),
      make("p", { class: "lead" }, "A ✓ means that the rows show the sentence, if the points to confirm are so. The page uses no AI and sends nothing: its second line forbids it. Click a sentence to see its rows, or change a number and see what happens."));
  }
  $("foot").append(
    make("p", {}, "A ✓ means that the table shows the sentence, in every fair way to read it, if the points to confirm are so and the words mean what they are said to mean. It does not mean that the table is right, or that the names are fair. A report can be proven in every sentence, leave no row out, and still not say what matters. That is for you to see: read what the table holds in its own words, and look at the rows."),
    SITE ? make("p", {}, "The examples are an invented bank account and the real history of the software project that this program belongs to. Nothing you open here leaves this tab.")
      : make("p", {}, "Whoever sent you this page could have changed it. If it matters, take the two files out and check them with your own copy of the program: ",
        make("button", { class: "plain", type: "button", onclick: () => save("report.md", state.report + (state.words ? `\n\n## Words\n\n${state.words}\n` : ""), "text/markdown") }, "report.md"), " ", make("button", { class: "plain", type: "button", onclick: () => save(DATA.items[0].name, state.table, "text/csv") }, DATA.items[0].name)),
    make("p", {}, `argus-check ${VERSION}. `, make("a", { href: DATA.home, rel: "noreferrer" }, "What it is, how it was tested, and what it cannot do")));
}

/** The text in a file, as spreadsheets and editors write it. A workbook or a PDF is no text. */
async function textIn(file) {
  const raw = new Uint8Array(await file.arrayBuffer()), begins = (...bytes) => bytes.every((b, i) => raw[i] === b), pdf = begins(0x25, 0x50, 0x44, 0x46, 0x2d);
  if (pdf || begins(0x50, 0x4b, 3, 4) || begins(0xd0, 0xcf, 0x11, 0xe0)) throw new CannotRead(`${file.name} is a ${pdf ? "PDF" : "workbook or a document"} and not a plain text. In Excel or another spreadsheet: File, Save As, CSV UTF-8.`);
  if (begins(0xff, 0xfe) || begins(0xfe, 0xff)) return new TextDecoder(raw[0] === 0xff ? "utf-16le" : "utf-16be").decode(raw);
  try { return new TextDecoder("utf-8", { fatal: true }).decode(raw); } catch { return new TextDecoder("windows-1252").decode(raw); }
}

function drawMore() {
  const answer = make("p", { id: "answer", "aria-live": "polite" }), field = make("input", { id: "lie", type: "text", autocomplete: "off", "aria-label": "A sentence about the table above", placeholder: "There were 21 cash deposits." });
  const ask = () => {
    const text = field.value.trim();
    if (!text || !state.world) { answer.replaceChildren(); return; }
    const s = judgeSentence(state.world, text), body = `I got this sentence proven although it is false:\n\n> ${text}\n\nTable: ${state.name}\nWhy it is false:\n`;
    answer.replaceChildren(...[make("span", { class: { PROVEN: "proven", WRONG: "wrong", PERSON: "person" }[s.status] }, make("b", {}, `${MARK[s.status]} ${{ PROVEN: "Proven.", WRONG: "Wrong.", PERSON: "For a person." }[s.status]} `)), s.status === "PROVEN" ? s.checks.map((c) => `${c.what}: ${c.found}`).join("; ") + ". " : `${s.why} `,
      s.status === "PROVEN" ? make("a", { href: `${DATA.issues}?title=${encodeURIComponent("A false sentence got a tick")}&body=${encodeURIComponent(body)}`, rel: "noreferrer", target: "_blank" }, "Is it false? Then you have won: tell us.") : ""]);
    lightRows(s.rows, false);
  };
  field.addEventListener("input", ask);
  const report = make("textarea", { id: "own-report", spellcheck: "false", placeholder: "Paste a report here, with its ## Words at the end." }), table = make("textarea", { id: "own-table", spellcheck: "false", placeholder: "Paste a table here, as CSV, or open a file." }), trouble = make("p", { class: "trouble", role: "alert" });
  const fill = (area) => make("input", { type: "file", accept: ".csv,.md,.txt,text/*", "aria-label": `Open a file for: ${area.placeholder}`, onchange: async (e) => { const file = e.target.files[0]; if (!file) return; try { area.value = await textIn(file); area.dataset.name = file.name; say(""); } catch (problem) { say(problem.message); } } });
  const say = (text) => { trouble.textContent = text; };
  const prompt = () => `Write a report about the table below. ${DATA.prompt}\n\n${DATA.guide}\n\nTHE TABLE\n\n${table.value.trim()}\n`;
  $("more").append(
    make("section", {}, make("h2", {}, "Try to get a lie past it"), make("p", {}, "Write a false sentence about the table above that still gets a ✓. If you find one, it is the most useful thing anybody can send."), make("div", { class: "try" }, field), answer),
    make("section", {}, make("h2", {}, "Use it on your own table"),
      make("ol", {}, make("li", {}, make("b", {}, "Open your table"), " below. It stays in this tab."), make("li", {}, make("b", {}, "Copy the instructions"), " and give them to the AI you already use. They hold the table and one page on how to write what can be proven. This step sends your table to that AI, so use invented or public data if you may not."),
        make("li", {}, make("b", {}, "Paste its report"), " below and check it. If something is wrong or left out, tell the AI what this page says."),),
      make("p", {}, "An AI that can use tools does all of this by itself: see “argus-check mcp” in the project."),
      make("div", { class: "files" }, make("div", {}, make("label", { for: "own-table" }, "The table"), table, fill(table)), make("div", {}, make("label", { for: "own-report" }, "The report"), report, fill(report))),
      make("div", { class: "row" }, make("button", { class: "plain", type: "button", onclick: async (e) => { if (!table.value.trim()) { say("Open a table first."); return; } say(""); await navigator.clipboard.writeText(prompt()).then(() => { e.target.textContent = "Copied"; }, () => say("The browser did not let me copy. Select and copy the guide from the project instead.")); } }, "Copy the instructions"),
        make("button", { class: "solid", type: "button", onclick: () => { if (!table.value.trim() || !report.value.trim()) { say("Both the table and the report are needed."); return; } say(""); open({ report: report.value, table: table.value, name: table.dataset.name ?? "table.csv" }); if (state.trouble) say(state.trouble); else $("verdict").scrollIntoView({ behavior: "smooth" }); } }, "Check it")), trouble));
}

drawFrame();
open(DATA.items[0]);
