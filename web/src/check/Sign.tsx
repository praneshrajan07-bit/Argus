import { useState } from "react";
import { FileCheck2, FileText, Landmark, Stamp } from "lucide-react";
import type { Answer, Check, Records, Statement } from "./engine";
import { Icon } from "./Findings";
import { save } from "./store";

export interface Settled {
  by: string;
  evidence: string;
}

export interface Signing {
  name: string;
  role: string;
  /** By the statement's own words: a statement that is changed afterwards needs a new answer. */
  settled: Record<string, Settled>;
  filing: Record<string, string>;
}

export const nothingSigned: Signing = { name: "", role: "", settled: {}, filing: {} };

interface Sealed {
  sealed: string;
  sheet: string;
  code: string;
  of: string;
}

const REGULATORS = [["OCC", "OCC"], ["FDIC", "FDIC"], ["FEDERAL_RESERVE", "Federal Reserve"], ["NCUA", "NCUA"]] as const;
const KINDS_OF_ACTIVITY = [
  ["STRUCTURING", "Cash kept below the $10,000 report"],
  ["LAYERING", "Money moved through several accounts"],
  ["WIRE_FRAUD", "Wire fraud"],
  ["OTHER_SUSPICIOUS", "Something else, described in the report"],
] as const;

const enough = (answer: Settled | undefined, name: string) => (answer?.by || name).trim().length >= 3 && (answer?.evidence ?? "").trim().length >= 5;

function Field(props: { label: string; value: string; onChange: (value: string) => void; hint?: string; type?: string; missing?: boolean }) {
  return (
    <label className={`field${props.missing ? " missing" : ""}`}>
      <span>{props.label}</span>
      <input type={props.type ?? "text"} value={props.value} placeholder={props.hint} autoComplete="off" aria-invalid={props.missing || undefined} onChange={(event) => props.onChange(event.target.value)} />
    </label>
  );
}

/** Every statement that the records cannot prove gets a name and the place of its evidence. Only then can the report be signed. */
export function Sign(props: {
  text: string;
  check: Check;
  reportName: string;
  records: { name: string; shown: Records } | null;
  signing: Signing;
  onChange: (signing: Signing) => void;
  ask: (message: Record<string, unknown>) => Promise<Answer>;
  ready: boolean;
}) {
  const { text, check, reportName, records, signing, onChange, ask, ready } = props;
  const [tried, setTried] = useState(false);
  const [trouble, setTrouble] = useState<string | null>(null);
  const [made, setMade] = useState<Sealed | null>(null);
  const [filing, setFiling] = useState<{ ready: boolean; missing: string[]; xml: string } | null>(null);
  const [wantsFiling, setWantsFiling] = useState(false);

  const open = check.statements.filter((s) => s.status === "NEEDS_A_PERSON" || s.status === "CONTRADICTS");
  const missing = open.filter((s) => !enough(signing.settled[s.text], signing.name));
  const fingerprint = JSON.stringify([text, records?.name, records?.shown.count, signing.name, signing.role, signing.settled]);
  const current = made && made.of === fingerprint ? made : null;
  const base = (reportName || "report").replace(/\.[a-z]+$/i, "");

  const settle = (s: Statement, change: Partial<Settled>) => {
    const before = signing.settled[s.text] ?? { by: "", evidence: "" };
    onChange({ ...signing, settled: { ...signing.settled, [s.text]: { ...before, ...change } } });
  };
  const fill = (key: string) => (value: string) => onChange({ ...signing, filing: { ...signing.filing, [key]: value } });

  const sign = async () => {
    setTried(true);
    setFiling(null);
    if (!records) return setTrouble("Open the bank’s records first. A report that was compared with nothing cannot be signed here.");
    if (missing.length > 0) return setTrouble(`${missing.length} ${missing.length === 1 ? "statement still needs" : "statements still need"} a name and where the evidence is.`);
    if (signing.name.trim().length < 3) return setTrouble("Type your name.");
    const settled = Object.fromEntries(open.map((s) => [s.number, { by: signing.settled[s.text]?.by || signing.name, evidence: signing.settled[s.text]?.evidence ?? "" }]));
    const answer = await ask({ do: "seal", text, settled, signed_by: signing.name, role: signing.role, report_name: reportName, records_name: records.name });
    if (!answer.ok) return setTrouble(answer.problem);
    setTrouble(null);
    setMade({ sealed: answer.sealed ?? "", sheet: answer.sheet ?? "", code: answer.code ?? "", of: fingerprint });
  };

  const f = signing.filing;
  const makeFiling = async () => {
    if (!current) return;
    const address = (who: string) => {
      const parts = { street: f[`${who}_street`], city: f[`${who}_city`], state: f[`${who}_state`]?.toUpperCase(), postal_code: f[`${who}_zip`]?.replace(/\D/g, "") };
      const given = Object.fromEntries(Object.entries(parts).filter(([, v]) => v));
      return Object.keys(given).length ? { ...given, country: "US" } : undefined;
    };
    const digits = (key: string) => f[key]?.replace(/\D/g, "") || undefined;
    const bank = { transmitter_name: f.bank_name, transmitter_tin: digits("bank_ein"), transmitter_address: address("bank"), transmitter_phone: digits("bank_phone"), transmitter_contact_name: f.office || undefined,
      filing_institution_name: f.bank_name, filing_institution_tin: digits("bank_ein"), filing_institution_address: address("bank"), filing_institution_regulator: f.regulator || "OCC", filing_institution_type: "DEPOSITORY",
      contact_office_name: f.office || undefined, contact_office_phone: digits("bank_phone"), activity_institution_name: f.bank_name, activity_at_filing_institution: true, no_branch_involved: true };
    const firm = f.subject_is === "firm";
    const names = (f.subject_name ?? records?.shown.holder ?? "").trim().split(/\s+/);
    const home = address("subject");
    const number = digits("subject_tin");
    const born = f.subject_born?.replace(/-/g, "") || undefined;
    const unknown = [...(home ? [] : ["address"]), ...(number ? [] : ["taxpayer_number"]), "document", ...(firm ? [] : [...(born ? [] : ["birth_date"]), "sex"])];
    const subject = { is_organization: firm, ...(firm ? {} : { last_name: names.at(-1), first_name: names[0], middle_name: names.length > 2 ? names.slice(1, -1).join(" ") : undefined }), address: home, taxpayer_number: number,
      taxpayer_number_type: number ? (firm ? "EIN" : "SSN_ITIN") : undefined, birth_date: firm ? undefined : born, unknown };
    const clean = (part: Record<string, unknown>) => Object.fromEntries(Object.entries(part).filter(([, v]) => v !== undefined && v !== ""));
    const answer = await ask({ do: "file", sealed: current.sealed, bank: clean(bank), subject: clean(subject), subject_name: names.join(" "), account_number: f.account ?? "", kinds: [f.kind || "STRUCTURING"],
      amount: f.amount ?? "", first: f.first || check.records_from, last: f.last || check.records_to });
    if (!answer.ok) return setTrouble(answer.problem);
    setTrouble(null);
    setFiling({ ready: answer.ready ?? false, missing: answer.missing ?? [], xml: answer.xml ?? "" });
  };

  return (
    <section className="signing" aria-labelledby="sign-title">
      <h2 id="sign-title">Settle the rest, then sign</h2>
      <p className="how">What the records cannot prove needs a person: a name, and where the evidence is. The name and the place go on the review sheet.</p>
      {open.length > 0 && (
        <ol className="answers">
          {open.map((s) => (
            <li key={s.number} className={s.status}>
              <p className="quote">
                <Icon status={s.status === "CONTRADICTS" ? "CONTRADICTS" : "NEEDS_A_PERSON"} /> {s.text}
              </p>
              {s.status === "CONTRADICTS" && <p className="against">Does not match. Correct it above. If the records are wrong and the report is right, say who stands by it.</p>}
              <div className="pair">
                <Field label="Who answers for it" value={signing.settled[s.text]?.by ?? signing.name} onChange={(by) => settle(s, { by })} missing={tried && (signing.settled[s.text]?.by ?? signing.name).trim().length < 3} />
                <Field label="Where the evidence is" hint="Account opening form, page 2" value={signing.settled[s.text]?.evidence ?? ""} onChange={(evidence) => settle(s, { evidence })} missing={tried && (signing.settled[s.text]?.evidence ?? "").trim().length < 5} />
              </div>
            </li>
          ))}
        </ol>
      )}
      <div className="pair signer">
        <Field label="Your name" value={signing.name} onChange={(name) => onChange({ ...signing, name })} missing={tried && signing.name.trim().length < 3} />
        <Field label="Your role" hint="BSA officer" value={signing.role} onChange={(role) => onChange({ ...signing, role })} />
      </div>
      <button type="button" className="main" disabled={!ready} onClick={() => void sign()}>
        <Stamp size={16} aria-hidden="true" /> Sign and seal
      </button>
      {trouble && (
        <p className="trouble" role="alert">
          {trouble}
        </p>
      )}
      {current && (
        <div className="sealed" role="status">
          <p>
            <b>Sealed.</b> Seal code <code>{current.code}</code>. It is printed on the review sheet, so the paper and the file can be compared. The seal shows that nothing was changed. It does not prove who typed a name.
          </p>
          <div className="tools">
            <button type="button" onClick={() => save(`${base}.sealed.json`, current.sealed, "application/json")}>
              <FileCheck2 size={16} aria-hidden="true" /> Save the sealed file
            </button>
            <button type="button" onClick={() => save(`${base} review sheet.html`, current.sheet, "text/html")}>
              <FileText size={16} aria-hidden="true" /> Save the review sheet
            </button>
            <button type="button" aria-expanded={wantsFiling} onClick={() => setWantsFiling(!wantsFiling)}>
              <Landmark size={16} aria-hidden="true" /> Make a FinCEN filing file
            </button>
          </div>
          {wantsFiling && (
            <form
              className="filing"
              onSubmit={(event) => {
                event.preventDefault();
                void makeFiling();
              }}
            >
              <p className="how">FinCEN asks for more than the report and the records hold. What you leave empty about the customer is filed as unknown, which is a statement to FinCEN.</p>
              <fieldset>
                <legend>Your institution</legend>
                <Field label="Name" value={f.bank_name ?? ""} onChange={fill("bank_name")} />
                <Field label="Employer number (EIN)" value={f.bank_ein ?? ""} onChange={fill("bank_ein")} />
                <Field label="Street" value={f.bank_street ?? ""} onChange={fill("bank_street")} />
                <Field label="City" value={f.bank_city ?? ""} onChange={fill("bank_city")} />
                <Field label="State" hint="CA" value={f.bank_state ?? ""} onChange={fill("bank_state")} />
                <Field label="ZIP code" value={f.bank_zip ?? ""} onChange={fill("bank_zip")} />
                <label className="field">
                  <span>Primary federal regulator</span>
                  <select value={f.regulator ?? "OCC"} onChange={(event) => fill("regulator")(event.target.value)}>
                    {REGULATORS.map(([value, word]) => (
                      <option key={value} value={value}>
                        {word}
                      </option>
                    ))}
                  </select>
                </label>
                <Field label="Office FinCEN can call" hint="BSA department" value={f.office ?? ""} onChange={fill("office")} />
                <Field label="Its telephone" type="tel" value={f.bank_phone ?? ""} onChange={fill("bank_phone")} />
              </fieldset>
              <fieldset>
                <legend>The customer</legend>
                <label className="field">
                  <span>A person or a firm</span>
                  <select value={f.subject_is ?? "person"} onChange={(event) => fill("subject_is")(event.target.value)}>
                    <option value="person">A person</option>
                    <option value="firm">A firm</option>
                  </select>
                </label>
                <Field label="Full name" value={f.subject_name ?? records?.shown.holder ?? ""} onChange={fill("subject_name")} />
                <Field label="Account number" value={f.account ?? ""} onChange={fill("account")} />
                <Field label="Street" value={f.subject_street ?? ""} onChange={fill("subject_street")} />
                <Field label="City" value={f.subject_city ?? ""} onChange={fill("subject_city")} />
                <Field label="State" value={f.subject_state ?? ""} onChange={fill("subject_state")} />
                <Field label="ZIP code" value={f.subject_zip ?? ""} onChange={fill("subject_zip")} />
                <Field label="Taxpayer number" value={f.subject_tin ?? ""} onChange={fill("subject_tin")} />
                {f.subject_is !== "firm" && <Field label="Date of birth" type="date" value={f.subject_born ?? ""} onChange={fill("subject_born")} />}
              </fieldset>
              <fieldset>
                <legend>The activity</legend>
                <label className="field">
                  <span>What kind</span>
                  <select value={f.kind ?? "STRUCTURING"} onChange={(event) => fill("kind")(event.target.value)}>
                    {KINDS_OF_ACTIVITY.map(([value, word]) => (
                      <option key={value} value={value}>
                        {word}
                      </option>
                    ))}
                  </select>
                </label>
                <Field label="Amount involved in dollars" value={f.amount ?? ""} onChange={fill("amount")} />
                <Field label="From" type="date" value={f.first ?? check.records_from ?? ""} onChange={fill("first")} />
                <Field label="To" type="date" value={f.last ?? check.records_to ?? ""} onChange={fill("last")} />
              </fieldset>
              <button type="submit" className="main">
                Make the filing file
              </button>
              {filing && (
                <div className="filing-result" role="status">
                  <p>
                    {filing.ready ? (
                      <>
                        <b>FinCEN’s published rules find nothing missing.</b> Try it in FinCEN’s own test system before you file: this page has not been tested there.
                      </>
                    ) : (
                      <>
                        <b>This is a draft. FinCEN would not take it yet.</b> Still missing:
                      </>
                    )}
                  </p>
                  {filing.missing.length > 0 && (
                    <ul>
                      {filing.missing.map((gap) => (
                        <li key={gap}>{gap}</li>
                      ))}
                    </ul>
                  )}
                  <button type="button" onClick={() => save(`${base}${filing.ready ? "" : " DRAFT"} FinCEN SAR.xml`, filing.xml, "application/xml")}>
                    Save {filing.ready ? "the filing file" : "the draft"}
                  </button>
                </div>
              )}
            </form>
          )}
        </div>
      )}
    </section>
  );
}
