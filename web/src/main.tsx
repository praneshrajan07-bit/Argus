import { lazy, StrictMode, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { CheckPage } from "./check/CheckPage";

// One page in front: checking a report. The operator's console works on a server's cases, and is fetched only when asked for.
const Console = lazy(() => import("./OperatorConsole"));
const isConsole = /^\/workbench(?:\/|$)/.test(window.location.pathname);

const rootEl = document.getElementById("root");
if (rootEl) {
  document.title = isConsole ? "ARGUS operator console" : "ARGUS: check a suspicious activity report before you sign it";
  createRoot(rootEl).render(<StrictMode>{isConsole ? <Suspense fallback={null}><Console /></Suspense> : <CheckPage />}</StrictMode>);
}
