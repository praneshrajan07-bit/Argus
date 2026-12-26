import { Check as Tick, CircleHelp, X } from "lucide-react";
import type { Check, RecordRow, Statement, Status } from "./engine";

export type Shown = Exclude<Status, "NO_CLAIM">;

export const KINDS: { status: Shown; word: string; title: string }[] = [
  { status: "CONTRADICTS", word: "wrong", title: "Does not match" },
  { status: "NEEDS_A_PERSON", word: "for you to settle", title: "The records cannot show it" },
  { status: "MATCHES", word: "agree", title: "Matches the records" },
];

export function Icon({ status }: { status: Shown }) {
  const Drawn = status === "CONTRADICTS" ? X : status === "MATCHES" ? Tick : CircleHelp;
  return <Drawn size={16} strokeWidth={2.4} aria-hidden="true" />;
}

export function rowsOf(statement: Statement): string[] {
  return [...new Set([...statement.problems.flatMap((p) => p.record_ids), ...statement.record_ids])];
}

/** Words of a wrong statement that nobody has compared either, so that correcting the number is not taken for all there is. */
function alsoOpen(s: Statement): string[] {
  const characters = [...s.text];
  return s.unconfirmed.filter(([a, b]) => b - a < s.end - s.start).slice(0, 8).map(([a, b]) => `“${characters.slice(a - s.start, b - s.start).join("")}”`);
}

/** Which rows of the records a statement rests on, as they are numbered in the person's own file. */
export function rowNumbers(ids: string[], rows: RecordRow[]): string {
  const numbers = rows.filter((r) => ids.includes(r.id) && r.row !== null).map((r) => r.row);
  if (numbers.length === 0) return "";
  const shown = numbers.slice(0, 12).join(", ") + (numbers.length > 12 ? ` and ${numbers.length - 12} more` : "");
  return `${numbers.length === 1 ? "Row" : "Rows"} ${shown}`;
}

export function Findings(props: {
  check: Check;
  rows: RecordRow[];
  filter: Shown;
  selected: number | null;
  onFilter: (status: Shown) => void;
  onSelect: (statement: number) => void;
}) {
  const { check, rows, filter, selected, onFilter, onSelect } = props;
  const listed = check.statements.filter((s) => s.status === filter);
  return (
    <section className="findings" aria-label="What was found">
      <div className="tabs" role="group" aria-label="Which statements to list">
        {KINDS.map(({ status, word }) => (
          <button key={status} type="button" className={`tab ${status}`} aria-pressed={filter === status} onClick={() => onFilter(status)}>
            <Icon status={status} />
            <b>{check.counts[status]}</b> {word}
          </button>
        ))}
      </div>
      {listed.length === 0 ? (
        <p className="nothing">{filter === "CONTRADICTS" ? (check.compared_with_records ? "Nothing in the report contradicts the records or itself." : "The report does not contradict itself. Open the records to compare it with them.") : filter === "MATCHES" ? "No statement was confirmed." : "Nothing is left for you to settle."}</p>
      ) : (
        <ol>
          {listed.map((s) => (
            <li key={s.number}>
              <button type="button" className={`finding ${s.status}`} aria-current={selected === s.number || undefined} onClick={() => onSelect(s.number)}>
                <span className="quote">{s.text}</span>
                {s.problems.length > 0
                  ? s.problems.slice(0, 3).map((p) => (
                      <span key={`${p.start}${p.code}`} className="found">
                        {p.said && p.said.length < s.text.length - 2 && <q>{p.said}</q>} {p.found}
                      </span>
                    ))
                  : s.status === "NEEDS_A_PERSON" && <span className="found">{s.reason}</span>}
                {s.status === "CONTRADICTS" && alsoOpen(s).length > 0 && <span className="found small">Your records also say nothing about {alsoOpen(s).join(", ")}.</span>}
                {s.status === "NEEDS_A_PERSON" &&
                  s.figures.slice(0, 3).map((f) => (
                    <span key={f.start} className="found small">
                      {f.said}: {f.found}
                    </span>
                  ))}
                {s.status !== "CONTRADICTS" && rowsOf(s).length > 0 && <span className="found small">{rowNumbers(rowsOf(s), rows)}</span>}
              </button>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
