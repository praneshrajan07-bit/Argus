import { useMemo, useRef } from "react";
import { offsetsOf, type Check, type Statement } from "./engine";

interface Mark {
  start: number;
  end: number;
  className: string;
}

const LOOKS: Record<Statement["status"], string> = { CONTRADICTS: "wrong", NEEDS_A_PERSON: "person", MATCHES: "agrees", NO_CLAIM: "" };

/** Cut the text wherever a mark begins or ends, so that each piece knows every mark that covers it. */
function pieces(text: string, check: Check | null, selected: number | null): Mark[] {
  if (!check) return [{ start: 0, end: text.length, className: "" }];
  const at = offsetsOf(text);
  const marks: Mark[] = [];
  for (const s of check.statements) {
    const chosen = s.number === selected ? " chosen" : "";
    if (LOOKS[s.status] || chosen) marks.push({ start: at(s.start), end: at(s.end), className: `${LOOKS[s.status]}${chosen}` });
    if (s.status === "CONTRADICTS") for (const p of s.problems) marks.push({ start: at(p.start), end: at(p.end), className: "exactly" });
    if (s.status === "NEEDS_A_PERSON") for (const [a, b] of s.unconfirmed) if (b - a < s.end - s.start) marks.push({ start: at(a), end: at(b), className: "unknown" });
  }
  const cuts = [...new Set([0, text.length, ...marks.flatMap((m) => [m.start, m.end])])].filter((c) => c >= 0 && c <= text.length).sort((a, b) => a - b);
  return cuts.slice(0, -1).map((start, i) => {
    const end = cuts[i + 1] ?? text.length;
    return { start, end, className: marks.filter((m) => m.start <= start && end <= m.end).map((m) => m.className).join(" ") };
  });
}

/**
 * The report, as a sheet a person can type on. The marks lie under a see-through text field, both set in the same type, so
 * the text stays an ordinary field for the keyboard, for spelling, and for a screen reader.
 */
export function Paper(props: {
  text: string;
  check: Check | null;
  /** The marks belong to an earlier text: they fade until the new result is there, and never look current. */
  stale: boolean;
  selected: number | null;
  onChange: (text: string) => void;
  onSelect: (statement: number | null) => void;
}) {
  const { text, check, stale, selected, onChange, onSelect } = props;
  const field = useRef<HTMLTextAreaElement>(null);
  const cut = useMemo(() => pieces(text, stale ? null : check, selected), [text, check, stale, selected]);

  const follow = () => {
    const caret = field.current?.selectionStart;
    if (caret === undefined || caret === null || !check || stale) return;
    const at = offsetsOf(text);
    onSelect(check.statements.find((s) => at(s.start) <= caret && caret <= at(s.end))?.number ?? null);
  };

  return (
    <div className={`paper${stale ? " stale" : ""}`}>
      <div className="marks" aria-hidden="true">
        {cut.map((piece) => (
          <span key={piece.start} className={piece.className || undefined}>
            {text.slice(piece.start, piece.end)}
          </span>
        ))}
        {"\n"}
      </div>
      <textarea
        ref={field}
        id="report"
        aria-label="The report"
        value={text}
        spellCheck={false}
        placeholder="Type or paste a report here, or open a file."
        onChange={(event) => onChange(event.target.value)}
        onClick={follow}
        onKeyUp={(event) => {
          if (event.key.startsWith("Arrow") || event.key === "Home" || event.key === "End") follow();
        }}
      />
    </div>
  );
}
