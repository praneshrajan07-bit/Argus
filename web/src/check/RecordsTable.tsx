import { useEffect, useRef } from "react";
import type { RecordRow, Records } from "./engine";

function money(value: string | null, currency: string): string {
  if (value === null) return "";
  const [whole = "0", part = ""] = value.replace("-", "").split(".");
  const figure = `${whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${(part + "00").slice(0, Math.max(2, part.length))}`;
  return `${value.startsWith("-") ? "-" : ""}${currency === "USD" ? "" : `${currency} `}${figure}`;
}

/** The person's own file as a table. The rows behind the chosen statement are lit and brought into view. */
export function RecordsTable({ records, lit }: { records: Records; lit: string[] }) {
  const box = useRef<HTMLDivElement>(null);
  const balances = records.rows.some((r) => r.balance !== null);
  const branches = records.rows.some((r) => r.place);
  const first = lit[0];
  useEffect(() => {
    const row = first ? box.current?.querySelector<HTMLElement>(`[data-id="${CSS.escape(first)}"]`) : null;
    if (row && box.current) box.current.scrollTo({ top: row.offsetTop - box.current.clientHeight / 3, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }, [first, lit]);
  return (
    <div className="records-box" ref={box} tabIndex={0} role="region" aria-label="The records">
      <table>
        <thead>
          <tr>
            <th scope="col">Row</th>
            <th scope="col">Date</th>
            <th scope="col">Description</th>
            {branches && <th scope="col">Branch</th>}
            <th scope="col" className="figure">Out</th>
            <th scope="col" className="figure">In</th>
            {balances && <th scope="col" className="figure">Balance</th>}
          </tr>
        </thead>
        <tbody>
          {records.rows.map((r: RecordRow) => (
            <tr key={r.id} data-id={r.id} className={lit.includes(r.id) ? "lit" : undefined}>
              <td>{r.row}</td>
              <td className="date">{r.date}</td>
              <td className="words">{r.text}</td>
              {branches && <td className="words">{r.place}</td>}
              <td className="figure">{money(r.out ?? r.between, r.currency)}</td>
              <td className="figure">{money(r.in, r.currency)}</td>
              {balances && <td className="figure">{money(r.balance, r.currency)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
      {records.count > records.rows.length && <p className="nothing">The first {records.rows.length.toLocaleString("en-US")} of {records.count.toLocaleString("en-US")} rows. All of them were compared.</p>}
    </div>
  );
}
