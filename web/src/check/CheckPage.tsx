import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { FileCheck2, FileText, FolderOpen, RotateCcw, Table2, Trash2 } from "lucide-react";
import exampleFile from "./example.json";
import { asBase64, Engine, type Answer, type Change, type Check, type Readiness, type Records, type Told } from "./engine";
import { Findings, KINDS, type Shown } from "./Findings";
import { Paper } from "./Paper";
import { RecordsTable } from "./RecordsTable";
import { enough, nothingSigned, Sign, type Signing } from "./Sign";
import { forgetWork, holdWork, keepWork, readWork, save } from "./store";
import "./check.css";

const example = exampleFile as unknown as { text: string; statement: string; records: Records; check: Check };
const SAMPLE_AT = "https://www.fincen.gov/resources/sar/sar-narratives-best-practices/";

interface OpenRecords {
  key: string; // which records the marks belong to
  name: string;
  file: string; // base64
  told: Told;
  shown: Records;
  notes: string[];
}

interface Question {
  text: string;
  otherwise: string;
  answers: { means: string; told: Told }[];
  name: string;
  file: string;
}

/** What is kept on this device between visits. */
interface Work {
  text: string;
  /** The text as it was opened, to show what was changed since. */
  opened?: string;
  reportName: string;
  records: OpenRecords | null;
  signing: Signing;
  savedAt?: string;
}

interface Result {
  text: string;
  recordsKey: string;
  check: Check | null;
  changes: Change[];
}

const exampleRecords: OpenRecords = { key: "example", name: "Invented statement", file: "", told: {}, shown: example.records, notes: [] };
const correctedName = (name: string | null) => `${(name || "report").replace(/\.[a-z]+$/i, "")} corrected.txt`;
const isTable = (name: string) => /\.(csv|tsv|xlsx|xls|json)$/i.test(name);

/** One sentence that says where the report stands. It is the first thing to read, so it never says more than was checked. */
function standing(check: Check | null, withRecords: boolean, sample: boolean, signing: Signing, sealed: boolean): { tone: Shown | "none"; line: string; more: string } {
  if (!check) return { tone: "none", line: "Nothing to check yet.", more: "Type or paste a report, or open a file." };
  const wrong = check.counts.CONTRADICTS;
  const open = check.counts.NEEDS_A_PERSON;
  const agree = check.counts.MATCHES;
  const statements = (n: number) => `${n} ${n === 1 ? "statement" : "statements"}`;
  const matching = `${statements(agree)} ${agree === 1 ? "agrees" : "agree"} with the records.`;
  const answered = check.statements.filter((s) => (s.status === "NEEDS_A_PERSON" || s.status === "CONTRADICTS") && enough(signing.settled[s.text], signing.name)).length;
  const settled = withRecords && answered > 0 && answered === wrong + open;
  if (wrong > 0) {
    if (settled) return { tone: "CONTRADICTS", line: `${statements(wrong)} ${wrong === 1 ? "does" : "do"} not match the records${sealed ? ", and the report is sealed all the same" : ""}.`, more: `${matching} The rest rests on the people named below, and the review sheet says so.` };
    return {
      tone: "CONTRADICTS",
      line: `${sample ? "This sample is not ready to sign." : "Do not sign yet."} ${statements(wrong)} ${wrong === 1 ? "is" : "are"} wrong.`,
      more: withRecords ? `${matching} ${open} ${open === 1 ? "is" : "are"} for you to settle, because the records cannot settle ${open === 1 ? "it" : "them"}.` : "The report contradicts itself. Open the records to compare the rest.",
    };
  }
  if (!withRecords) return { tone: "NEEDS_A_PERSON", line: "The report does not contradict itself.", more: "Nothing was compared with any records yet. Open the bank's statement to do that." };
  if (settled) return { tone: "NEEDS_A_PERSON", line: `${sealed ? "Sealed. " : ""}Nothing contradicts the records. ${statements(open)} ${open === 1 ? "rests" : "rest"} on the ${open === 1 ? "person" : "people"} named below.`, more: `${matching}${sealed ? "" : " Sign it at the end of this page."}` };
  if (open > 0) return { tone: "NEEDS_A_PERSON", line: `Nothing contradicts the records, but ${statements(open)} ${open === 1 ? "is" : "are"} not confirmed.`, more: `${matching} The other ${open === 1 ? "one is" : `${open} are`} for you to settle${answered > 0 ? `, and ${answered} of them ${answered === 1 ? "has" : "have"} an answer already` : ""}.` };
  if (agree === 0) return { tone: "none", line: "No statement about the customer or the money was found.", more: "" };
  return { tone: "MATCHES", line: `${sealed ? "Sealed. " : ""}${agree === 1 ? "The one statement agrees" : `All ${statements(agree)} agree`} with the records.`, more: "The records cannot say whether anything is missing from the report, or whether it should be filed." };
}

export function CheckPage() {
  const [readiness, setReadiness] = useState<Readiness>({ state: "loading", done: 0, total: 0 });
  const [text, setText] = useState(example.text);
  const [reportName, setReportName] = useState<string | null>(null);
  const [records, setRecords] = useState<OpenRecords | null>(exampleRecords);
  const [result, setResult] = useState<Result>({ text: example.text, recordsKey: "example", check: example.check, changes: [] });
  const [opened, setOpened] = useState(example.text); // the report as it came, before anybody corrected it
  const [sealed, setSealed] = useState(false);
  const [leftHere, setLeftHere] = useState<string | null>(null); // when the work on the screen was left here, until something new is opened
  const [selected, setSelected] = useState<number | null>(example.check.statements.find((s) => s.status === "CONTRADICTS")?.number ?? null);
  const [filter, setFilter] = useState<Shown>("CONTRADICTS");
  const [question, setQuestion] = useState<Question | null>(null);
  const [notCustomer, setNotCustomer] = useState<string[]>([]);
  const [trouble, setTrouble] = useState<string | null>(null);
  const [dropping, setDropping] = useState(false);
  const [leftOut, setLeftOut] = useState(false); // light the transactions the report never mentions
  const [signing, setSigning] = useState<Signing>(nothingSigned);
  const [kept, setKept] = useState<Work | null>(null); // the person's own work, while the example is on the screen
  const [keeps, setKeeps] = useState<boolean | null>(null);
  const [keeper, setKeeper] = useState<boolean | null>(null); // whether this tab is the one that keeps work on the device
  const [sealedFile, setSealedFile] = useState<{ name: string; answer: Answer } | null>(null);
  const engine = useRef<Engine | null>(null);
  const held = useRef("nothing"); // the key of the records the worker has open
  const counted = useRef(0);
  const wrongBefore = useRef(example.check.counts.CONTRADICTS);
  const reportInput = useRef<HTMLInputElement>(null);
  const recordsInput = useRef<HTMLInputElement>(null);
  const sealedInput = useRef<HTMLInputElement>(null);

  const recordsKey = records?.key ?? "none";
  const isExample = records === exampleRecords && reportName === null;
  const ready = readiness.state === "ready";
  const stale = result.text !== text || result.recordsKey !== recordsKey;
  const check = stale ? null : result.check;

  const [attempt, setAttempt] = useState(1);
  useEffect(() => {
    const started = new Engine(setReadiness);
    engine.current = started;
    held.current = "nothing";
    return () => started.stop();
  }, [attempt]);

  // Open where the person left off, and write down every change of their own work.
  const show = useCallback((work: Work) => {
    setText(work.text);
    setOpened(work.opened ?? work.text);
    setReportName(work.reportName);
    setRecords(work.records);
    setSigning(work.signing);
    setSelected(null);
    setKept(null);
  }, []);
  const looked = useRef(false);
  useEffect(() => {
    void holdWork().then(async (isMine) => {
      setKeeper(isMine);
      const work = isMine ? await readWork<Work>() : undefined;
      if (work && !looked.current) {
        show(work);
        setLeftHere(work.savedAt ?? "");
      }
      looked.current = true;
    });
  }, [show]);
  useEffect(() => {
    if (!looked.current || !keeper || isExample) return;
    const timer = setTimeout(() => {
      const empty = text === "" && (records === null || records === exampleRecords);
      if (!empty) void keepWork({ text, opened, reportName: reportName ?? "", records: records === exampleRecords ? null : records, signing, savedAt: new Date().toISOString() } satisfies Work).then(setKeeps);
    }, 250);
    return () => clearTimeout(timer);
  }, [text, opened, reportName, records, signing, isExample, keeper]);

  /** See to it that the worker compares with the records on the screen, and no others. */
  const agreeOnRecords = useCallback(async () => {
    if (held.current === recordsKey || !engine.current) return;
    held.current = recordsKey;
    if (records === null) await engine.current.ask({ do: "forget_records" });
    else await engine.current.ask({ do: "open_records", file: records === exampleRecords ? await asBase64(new Blob([example.statement])) : records.file, told: records.told });
  }, [records, recordsKey]);

  // Check again after every change, a moment after the last key.
  useEffect(() => {
    if (!ready || !stale) return;
    let current = true;
    const timer = setTimeout(async () => {
      await agreeOnRecords();
      const answer = await engine.current?.ask({ do: "check", text, opened });
      if (!current || !answer) return;
      if (answer.ok) {
        setTrouble(null);
        setResult({ text, recordsKey, check: answer.check ?? null, changes: answer.changes ?? [] });
        const wrong = answer.check?.counts.CONTRADICTS ?? 0;
        if (wrong === 0 && (answer.check?.counts.NEEDS_A_PERSON ?? 0) > 0) setFilter((now) => (now === "CONTRADICTS" ? "NEEDS_A_PERSON" : now)); // what is left to do
        if (wrong > 0 && wrongBefore.current === 0) setFilter("CONTRADICTS");
        wrongBefore.current = wrong;
      } else setTrouble(answer.problem);
    }, 160);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [ready, stale, text, opened, recordsKey, agreeOnRecords]);

  const openRecords = useCallback(async (name: string, file: string, told: Told) => {
    const answer = await engine.current?.ask({ do: "open_records", file, told });
    if (!answer) return;
    if (!answer.ok) setTrouble(`${name}: ${answer.problem}`);
    else if (answer.question) setQuestion({ text: answer.question, otherwise: answer.otherwise ?? "", answers: answer.answers ?? [], name, file });
    else if (answer.records) {
      const key = `opened ${++counted.current}`;
      held.current = key;
      setRecords({ key, name, file, told, shown: answer.records, notes: answer.notes ?? [] });
      setQuestion(null);
      setTrouble(null);
    }
  }, []);

  const openReport = useCallback(async (name: string, file: string) => {
    const answer = await engine.current?.ask({ do: "open_report", file });
    if (!answer) return;
    if (!answer.ok) setTrouble(`${name}: ${answer.problem}`);
    else {
      setText(answer.text ?? "");
      setOpened(answer.text ?? "");
      setReportName(name);
      setSigning(nothingSigned); // a new report gets no name and no answer that was given for another one
      setLeftHere(null);
      setSelected(null);
      setFilter("CONTRADICTS");
      setTrouble(answer.notes?.length ? answer.notes.join(" ") : null);
    }
  }, []);

  const openSealed = useCallback(async (name: string, file: string) => {
    const answer = await engine.current?.ask({ do: "open_sealed", file });
    if (answer) setSealedFile({ name, answer });
  }, []);

  /** Whatever was opened or dropped: a table is taken for the records, everything else for the report. */
  const take = useCallback(
    async (files: Iterable<File>, as?: "report" | "records") => {
      const own = [...files];
      const wasExample = isExample;
      const unfit = own.find((file) => /\.(pdf|png|jpe?g|gif|heic|webp|zip|exe|msg|eml|pptx?|mp4)$/i.test(file.name));
      if (unfit) return setTrouble(`${unfit.name} cannot be read here. The report has to be Word or text, the records CSV or Excel.`);
      // A table is never the report, whichever button it came through.
      const asReport = (file: File) => !isTable(file.name) && as !== "records";
      const changed = !isExample && opened !== "" && text !== opened;
      const answers = Object.values(signing.settled).filter((a) => a.evidence.trim()).length;
      if (own.some((file) => asReport(file) && !/\.sealed\.json$/i.test(file.name)) && !isExample && (changed || answers > 0)) {
        const lost = [changed ? "your corrections" : "", answers > 0 ? `${answers} ${answers === 1 ? "answer" : "answers"}` : ""].filter(Boolean).join(" and ");
        if (!window.confirm(`Open another report? It takes the place of this one, with ${lost}. Save the corrected text first if you need it.`)) return;
      }
      let gotReport = false;
      let gotRecords = false;
      for (const file of own) {
        const encoded = await asBase64(file);
        if (/\.sealed\.json$/i.test(file.name) && as === undefined) {
          await openSealed(file.name, encoded);
          continue;
        }
        if (as === "records" || isTable(file.name)) {
          await openRecords(file.name, encoded, {});
          gotRecords = true;
          if (as === "report") setTrouble(`${file.name} is a table, so it was opened as the bank’s records. Your report is Word or text.`);
          if (as === "records" && /\.(docx|txt|md)$/i.test(file.name)) setTrouble((now) => (now ? `${now} If this is the report, use “Open your report”.` : now));
        } else {
          await openReport(file.name, encoded);
          gotReport = true;
        }
      }
      // A person's own report is not compared with the example's statement, nor the other way round.
      if (wasExample && gotReport && !gotRecords) setRecords(null);
      if (wasExample && gotRecords && !gotReport) {
        setText("");
        setOpened("");
        setReportName("");
      }
    },
    [isExample, openRecords, openReport, openSealed, opened, text, signing],
  );

  const backToExample = () => {
    if (reportName !== null && (text !== "" || records !== null)) setKept({ text, opened, reportName, records: records === exampleRecords ? null : records, signing });
    setSigning(nothingSigned);
    setText(example.text);
    setOpened(example.text);
    setReportName(null);
    setRecords(exampleRecords);
    setQuestion(null);
    setTrouble(null);
    setNotCustomer([]);
    setFilter("CONTRADICTS");
    setSelected(example.check.statements.find((s) => s.status === "CONTRADICTS")?.number ?? null);
  };

  const empty = () => {
    const own = kept !== null || (!isExample && (text !== "" || records !== null));
    if (own && !window.confirm(keeper ? "Delete the report, the records and your answers from this device?" : "Take the report, the records and your answers off this page?")) return;
    if (keeper) void forgetWork();
    setKept(null);
    setKeeps(null);
    setSigning(nothingSigned);
    setLeftHere(null);
    setText("");
    setOpened("");
    setReportName("");
    setRecords(null);
    setSelected(null);
    setQuestion(null);
    setTrouble(null);
    setNotCustomer([]);
  };

  const chosen = check?.statements.find((s) => s.number === selected) ?? null;
  const unmentioned = check?.unmentioned_record_ids ?? [];
  const lit = useMemo(() => (leftOut && unmentioned.length > 0 ? unmentioned : chosen ? [...new Set([...chosen.problems.flatMap((p) => p.record_ids), ...chosen.record_ids])] : []), [chosen, leftOut, unmentioned]);
  const where = standing(check, records !== null, isExample, signing, sealed);
  const changes = !stale && opened !== "" ? result.changes : [];
  const asks = check && records && records !== exampleRecords && !records.shown.holder && !records.told.holder ? check.unknown_names.find((n) => !notCustomer.includes(n)) : undefined;

  const whoseIsOpen = check !== null && records !== null && records !== exampleRecords && !records.shown.holder && !records.told.holder && (asks !== undefined || notCustomer.length > 0);
  const sayWhose = (name: string) => {
    if (!records) return;
    const { holder: _, ...told } = records.told;
    if (!name.trim() && records.told.holder) setNotCustomer([...notCustomer, String(records.told.holder)]);
    void openRecords(records.name, records.file, name.trim() ? { ...told, holder: name.trim() } : told);
  };

  const select = (number: number | null) => {
    setLeftOut(false);
    setSelected(number);
    const status = check?.statements.find((s) => s.number === number)?.status;
    if (status && status !== "NO_CLAIM") setFilter(status);
  };

  return (
    <div
      className="check-page"
      onDragOver={(event) => {
        event.preventDefault();
        if (ready) setDropping(true);
      }}
      onDragLeave={(event) => {
        if (event.currentTarget === event.target) setDropping(false);
      }}
      onDrop={(event) => {
        event.preventDefault();
        setDropping(false);
        if (ready) void take(event.dataTransfer.files);
      }}
    >
      <header>
        <p className="name">ARGUS</p>
        <h1>Check a suspicious activity report against the bank’s records before you sign it.</h1>
        <p className="how">
          Every statement is compared with the transactions. What does not match turns red. What the records cannot show is left to you. The check runs in this browser tab, and nothing you open is sent anywhere.
        </p>
      </header>

      <section className={`standing ${where.tone}`} aria-live="polite">
        {stale && text.trim() ? (
          <>
            <p className="line">{ready ? "Checking..." : readiness.state === "failed" ? "Not checked." : isExample ? "Your change is checked as soon as the checker is ready." : "Your report is checked as soon as the checker is ready."}</p>
            <p className="more">Marks show only what was checked, so there are none right now.</p>
          </>
        ) : (
          <>
            <p className="line">{where.line}</p>
            <p className="more">{where.more}</p>
          </>
        )}
      </section>

      <Loading
        readiness={readiness}
        example={isExample}
        again={() => {
          setReadiness({ state: "loading", done: 0, total: 0 });
          setAttempt(attempt + 1);
        }}
      />

      <div className="tools">
        <button type="button" className="main" disabled={!ready} onClick={() => reportInput.current?.click()}>
          <FileText size={16} aria-hidden="true" /> Open your report
        </button>
        <button type="button" className="main" disabled={!ready} onClick={() => recordsInput.current?.click()}>
          <Table2 size={16} aria-hidden="true" /> Open the bank’s records
        </button>
        {!isExample && (
          <button type="button" onClick={backToExample}>
            <RotateCcw size={16} aria-hidden="true" /> Back to the example
          </button>
        )}
        {isExample && kept && (
          <button type="button" onClick={() => show(kept)}>
            <RotateCcw size={16} aria-hidden="true" /> Back to your report
          </button>
        )}
        {(text !== "" || records !== null) && (
          <button type="button" onClick={empty}>
            <Trash2 size={16} aria-hidden="true" /> {isExample && !kept ? "Start empty" : "Delete and start empty"}
          </button>
        )}
        <span className="kinds">Word or text for the report. CSV or Excel for the records. You can also drop them anywhere on this page.</span>
        <input ref={reportInput} type="file" accept=".txt,.md,.docx,text/plain" hidden onChange={(event) => { void take(event.target.files ?? [], "report"); event.target.value = ""; }} />
        <input ref={recordsInput} type="file" accept=".csv,.tsv,.xlsx,.json,text/csv" hidden onChange={(event) => { void take(event.target.files ?? [], "records"); event.target.value = ""; }} />
      </div>

      {leftHere !== null && !isExample && (
        <p className="kinds left-here">
          This is the report that was left on this device{leftHere ? ` on ${new Date(leftHere).toLocaleDateString("en-US", { dateStyle: "long" })}` : ""}. Open your own to put it in its place, or delete it.
        </p>
      )}
      {keeper === false && <p className="kinds other-tab">This page is open in another tab, and that one keeps your work. What you do in this tab is not kept: save it before you close the tab.</p>}
      {trouble && (
        <p className="trouble" role="alert">
          {trouble}
        </p>
      )}
      {question && (
        <section className="question" aria-label="A question about your file">
          <p>
            <b>{question.name}</b> can be read in two ways. {question.text} {question.otherwise}
          </p>
          {question.answers.map((a) => (
            <button key={a.means} type="button" onClick={() => void openRecords(question.name, question.file, a.told)}>
              {a.means}
            </button>
          ))}
        </section>
      )}
      {whoseIsOpen && (
        <section className="question" aria-label="Whose records these are">
          <p>
            The records do not say whose account it is. {asks ? <>Is <b>{asks}</b> the customer? If so, statements that use this name can be checked too.</> : "Type the customer’s name, and statements that use it can be checked too."}
          </p>
          {asks && (
            <>
              <button type="button" onClick={() => sayWhose(asks)}>
                Yes
              </button>
              <button type="button" onClick={() => setNotCustomer([...notCustomer, asks])}>
                No
              </button>
            </>
          )}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sayWhose(String(new FormData(e.currentTarget).get("holder") ?? ""));
            }}
          >
            <input name="holder" aria-label="The customer’s name" placeholder={asks ? "Or type the customer’s name" : "The customer’s name"} maxLength={200} autoComplete="off" />
            <button type="submit">Use this name</button>
          </form>
        </section>
      )}

      <main>
        <section className="sheet" aria-label="The report">
          <h2>
            {reportName ? reportName : reportName === "" ? "Your report" : "A sample report"}
            {isExample && (
              <small>
                From{" "}
                <a href={SAMPLE_AT} target="_blank" rel="noreferrer">
                  FinCEN’s own teaching sample
                </a>
                , shortened, words unchanged. Click into it and change any number.
              </small>
            )}
            {!isExample && text !== "" && <small>Click into the text to correct it. Every change is checked again.</small>}
          </h2>
          <Paper text={text} check={check} stale={stale} selected={selected} onChange={setText} onSelect={select} />
          {changes.length > 0 && (
            <details className="changes">
              <summary>
                {changes.length} {changes.length === 1 ? "change" : "changes"} since it was opened
              </summary>
              <ul>
                {changes.map((c, i) => (
                  <li key={i}>
                    {c.was ? <del>{c.was}</del> : "Added:"} {c.now ? <ins>{c.now}</ins> : "was taken out"}
                  </li>
                ))}
              </ul>
              <button type="button" onClick={() => save(correctedName(reportName), text, "text/plain")}>
                <FileText size={16} aria-hidden="true" /> Save the corrected text
              </button>
              <button type="button" onClick={() => setText(opened)}>
                <RotateCcw size={16} aria-hidden="true" /> Undo all changes
              </button>
            </details>
          )}
          {opened !== "" && text.trim() === "" && (
            <button type="button" onClick={() => setText(opened)}>
              <RotateCcw size={16} aria-hidden="true" /> Bring the report back as it was opened
            </button>
          )}
          {chosen && chosen.status !== "NO_CLAIM" && (
            <p className={`answer-here ${chosen.status}`} aria-hidden="true">
              {chosen.problems.length > 0 ? chosen.problems.map((p) => p.found).join(" ") : chosen.reason}
            </p>
          )}
        </section>
        <div className="side">
          {check ? (
            <Findings check={check} rows={records?.shown.rows ?? []} filter={filter} selected={selected} onFilter={setFilter} onSelect={select} />
          ) : (
            <section className="findings waiting" aria-hidden="true">
              <div className="tabs">
                {KINDS.map(({ status, word }) => (
                  <span key={status} className="tab">
                    {word}
                  </span>
                ))}
              </div>
            </section>
          )}
          <section className="records" aria-label="The records it is compared with">
            <h2>
              {records ? records.name : "No records yet"}
              {records === exampleRecords && <small>Made up to go with the sample. No real account.</small>}
              {records && records !== exampleRecords && (
                <small>
                  {records.shown.count} transactions{records.told.holder ? `, account of ${String(records.told.holder)}, as you said. ` : records.shown.holder ? `, account of ${records.shown.holder}` : ""}
                  {records.told.holder ? (
                    <button type="button" className="undo-name" onClick={() => sayWhose("")}>
                      Change this
                    </button>
                  ) : null}
                </small>
              )}
            </h2>
            {records && check && unmentioned.length > 0 && (
              <button type="button" className="left-out" aria-pressed={leftOut} onClick={() => setLeftOut(!leftOut)}>
                {unmentioned.length} {unmentioned.length === 1 ? "transaction is" : "transactions are"} not mentioned in the report. {leftOut ? "Hide them" : "Show them"}
              </button>
            )}
            {records ? (
              <RecordsTable records={records.shown} lit={lit} />
            ) : (
              <button type="button" className="empty" disabled={!ready} onClick={() => recordsInput.current?.click()}>
                <FolderOpen size={20} aria-hidden="true" />
                Open the bank’s statement or a table of the transactions. Without it, only contradictions inside the report are found.
              </button>
            )}
            {records && records.notes.length > 0 && <p className="nothing">{records.notes.slice(0, 4).join(" ")}</p>}
          </section>
        </div>
      </main>

      {check && text.trim() !== "" && (
        <Sign
          text={text}
          check={check}
          reportName={reportName ?? "FinCEN sample"}
          records={records ? { name: records.name, shown: records.shown } : null}
          opened={opened === "" ? null : opened}
          changed={changes.length}
          signing={signing}
          onChange={setSigning}
          onSealed={setSealed}
          ask={async (message) => {
            await agreeOnRecords(); // the example was checked beforehand, so the worker may not have its records yet
            return (await engine.current?.ask(message)) ?? { ok: false, problem: "The checker is not ready yet." };
          }}
          ready={ready}
        />
      )}

      <section className="sealed-check" aria-label="Check a sealed file">
        <button type="button" disabled={!ready} onClick={() => sealedInput.current?.click()}>
          <FileCheck2 size={16} aria-hidden="true" /> Check a sealed file
        </button>
        <span className="kinds">Shows whether anything in it was changed after it was signed.</span>
        <input ref={sealedInput} type="file" accept=".json" hidden onChange={(event) => { const file = event.target.files?.[0]; if (file) void asBase64(file).then((encoded) => openSealed(file.name, encoded)); event.target.value = ""; }} />
        {sealedFile && <SealedFile name={sealedFile.name} answer={sealedFile.answer} />}
      </section>

      <footer>
        <p>
          ARGUS does not decide whether to file, and does not look for what a report leaves out. It uses no AI to check: the same text and records always give the same result. {keeps === false || keeper === false
            ? "This tab keeps nothing between visits, so save the sealed file before you close it."
            : "Your report, records and answers are kept in this browser on this device until you delete them, and go nowhere else. Anybody who can use this browser profile can read them."}
        </p>
      </footer>
      {dropping && <div className="drop-here">Drop the report, the records, or both</div>}
    </div>
  );
}

function SealedFile({ name, answer }: { name: string; answer: Answer }) {
  if (!answer.ok || !answer.review) {
    return (
      <p className="standing CONTRADICTS" role="alert">
        <b>{name}:</b> {answer.ok ? "This is not a sealed review." : answer.problem}
      </p>
    );
  }
  const { review, code, sheet } = answer;
  return (
    <div className="standing MATCHES" role="status">
      <p>
        <b>{name}</b> is as it was sealed on {new Date(review.sealed_at).toLocaleDateString("en-US", { dateStyle: "long" })} by {review.signed_by.name}
        {review.signed_by.role ? `, ${review.signed_by.role}` : ""}. Seal code <code>{code}</code>. Compare it with the one on the signed review sheet.
      </p>
      <button type="button" onClick={() => save(`${name.replace(/\.sealed\.json$/i, "")} review sheet.html`, sheet ?? "", "text/html")}>
        <FileText size={16} aria-hidden="true" /> Save its review sheet
      </button>
    </div>
  );
}

function Loading({ readiness, example, again }: { readiness: Readiness; example: boolean; again: () => void }) {
  if (readiness.state === "ready") return null;
  if (readiness.state === "failed") {
    return (
      <div className="loading failed" role="alert">
        <p>The checker could not start here: {readiness.why} {example ? "The example below was checked beforehand." : "Your report was not checked."} An up-to-date Chrome, Edge, Firefox or Safari runs it.</p>
        <button type="button" onClick={again}>
          <RotateCcw size={16} aria-hidden="true" /> Try again
        </button>
      </div>
    );
  }
  const fetched = readiness.state === "starting" || (readiness.total > 0 && readiness.done >= readiness.total);
  const share = fetched ? 1 : readiness.total > 0 ? readiness.done / readiness.total : 0;
  return (
    <div className="loading">
      <progress max={1} value={share} aria-label="Getting the checker" />
      <span>
        {fetched
          ? "Starting the checker. This takes a few seconds."
          : `Getting the checker${readiness.total ? `: ${(readiness.done / 1e6).toFixed(1)} of ${(readiness.total / 1e6).toFixed(1)} MB` : "..."}. It is fetched once and then works without a network.`}{" "}
        {example ? "The example below is already checked." : ""}
      </span>
    </div>
  );
}
