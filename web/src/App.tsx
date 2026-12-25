import { useCallback, useEffect, useState } from "react";
import { Shield } from "lucide-react";
import { fetchWorkbenchCase, fetchWorkbenchOverview, getSessionAuth, NoAnswer, setSessionAuth } from "./api/client";
import { Console } from "./Console";
import type { WorkbenchCaseResponse, WorkbenchOverviewResponse } from "./types/argus";

type Connection =
  | { state: "looking" }
  | { state: "connected"; overview: WorkbenchOverviewResponse; firstCase: WorkbenchCaseResponse }
  | { state: "no-server" | "needs-token" | "failed"; message: string };

/** The console works on a server's cases. Without a server there is nothing true to show, so this page says that. */
export function App() {
  const [connection, setConnection] = useState<Connection>({ state: "looking" });
  const [token, setToken] = useState("");

  const connect = useCallback(async () => {
    setConnection({ state: "looking" });
    try {
      const overview = await fetchWorkbenchOverview();
      const firstCase = await fetchWorkbenchCase(overview.cases[0]?.target_id ?? "demo");
      setConnection({ state: "connected", overview, firstCase });
    } catch (err) {
      setConnection(
        err instanceof NoAnswer
          ? { state: err.why, message: err.message }
          : { state: "failed", message: err instanceof Error ? err.message : "The server sent something this page cannot read." },
      );
    }
  }, []);

  useEffect(() => {
    void connect();
  }, [connect]);

  if (connection.state === "connected") {
    return <Console firstOverview={connection.overview} firstCase={connection.firstCase} />;
  }

  return (
    <main className="no-server">
      <Shield size={28} aria-hidden="true" />
      <h1>ARGUS operator console</h1>
      {connection.state === "looking" ? (
        <p role="status">Looking for a server at this address...</p>
      ) : (
        <>
          <p role="alert">{connection.message}</p>
          {connection.state === "no-server" && (
            <>
              <p>The console works on cases that a server holds. It shows nothing it did not get from one, so there is nothing to see here yet.</p>
              <p>To start one on this computer:</p>
              <pre>argus serve</pre>
              <p>
                Then open <code>http://127.0.0.1:8080</code>.
              </p>
            </>
          )}
          {connection.state === "needs-token" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setSessionAuth(token, getSessionAuth().operatorId);
                setToken("");
                void connect();
              }}
            >
              <label htmlFor="access-token">Access token. It stays in this tab and is gone when you close it.</label>
              <input id="access-token" className="input mono" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
              <button type="submit" className="btn btn-primary" disabled={!token.trim()}>
                Use this token
              </button>
            </form>
          )}
          <button type="button" className="btn" onClick={() => void connect()}>
            Try again
          </button>
        </>
      )}
    </main>
  );
}
