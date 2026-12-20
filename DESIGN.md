# `DESIGN.md` — ARGUS v3.0 Enterprise Forensic Workbench & Archival Proof System Specification

> **Status:** Machine-Enforced Specification (`ADR-023`, `tests/test_dual_surface_inspector.py`, `web/`)
> **Scope:** Dual-tier human & agent experience:
> 1. **Flagship Enterprise Web Application (`web/`):** React 19 + TypeScript + Vite Tri-Pane AML Graph Forensics, Live AI-to-Z3 Investigation Studio & Cryptographic Proof Workbench (deployed on Azure Static Web Apps + Container Apps `/v1/*`).
> 2. **Air-Gapped Archival Regulatory Workpaper (`argus_verify/ui/`):** Offline No-JS printable workpapers (`--export-workpaper`), Sidecar `/inspector/{id}` SSR pages, OWASP LLM01 `/inspector/{id}/md` Spotlighting surface, and `/llms.txt`.

---

## 1. Governing Product Principle: Real-World Forensic Craft + Mathematical Honesty

ARGUS is a **real-world institutional AML Graph Forensics & Proof-Carrying Compliance Platform**, combining the visual precision, multi-pane spatial ergonomics, and interactive power of tier-1 intelligence workbenches (**Palantir Foundry, Chainalysis Reactor, Sardine, Unit21, and Linear**) with **mathematical proof honesty**:

- Every English sentence in a Suspicious Activity Report (`WHO`, `WHAT`, `WHERE`, `WHEN`, `WHY`, `HOW`) binds bi-directionally to its backing `CanonicalLedger` transaction(s), interactive multi-hop graph edge(s), conserved `Decimal` `net_amount`, `BankPolicyPack` clause, Z3 `QF_LIA` verdict / MUS (or open Cyrus Omar MLRO `TypedHole` $\square_{\text{MLRO}}$), and Ed25519 + NIST FIPS 204 `ML-DSA-65` RFC 9942/9964 `COSE_Sign1` signature.
- Visual craft serves **cognitive clarity under high analytical load** — never fake decorative bloat, never hallucinated confidence meters, and never keyless fake "Approve" buttons.

---

## 2. Dual-Tier Architecture & Security Sovereignty

### 2.1 Enterprise Web Workbench (`web/`)
- **Modern Compiled Stack:** React 19, TypeScript (`strict: true`), Vite, modular design tokens, crisp vector iconography (`lucide-react`), and an interactive pan/zoom Multi-Hop Graph Forensics & Timeline Scrubber engine.
- **Tri-Pane Workbench Ergonomics:**
  1. **Left Navigation & Context Rail:** Workspace switcher (`Alert Queue`, `Graph Forensics`, `AI -> Z3 Studio`, `SAR Proof Workbench`, `Canary & Drift Observatory`), live Case Selector, 30-day BSA statutory SLA clock, and `Cmd+K` Global Forensic Command Palette.
  2. **Center Analytical Canvas:** Interactive pan/zoom Entity -> Account -> Wallet money-flow topology with conserved `Decimal` edge weights, typology highlighters (`Structuring`, `Layering`, `FX Conservation`, `Ineligible/Reversed`), and bottom-docked **Chronological Timeline Scrubber** overlaying the statutory CTR floor (`$10,000`) & `[80%, 100%)` structuring band.
  3. **Right Contextual Proof & Governance Inspector:** Instant selection details for nodes, edges, bound `ClaimIR` spans, Lean-style Proof-Goal Card ($\Gamma \vdash \varphi$), Cyrus Omar `TypedHole` MLRO Sign-Off Studio (with live Separation-of-Duties `material_contributors` guard), and live **9-Domain Browser `SubtleCrypto`** signature verification.
- **Zero External CDNs & Strict CSP3:** All JavaScript, CSS, SVG icons, and assets bundle locally into static artifacts served under strict `Content-Security-Policy` (zero `cdn.jsdelivr`, zero `fonts.googleapis`, zero `unpkg.com`, zero `unsafe-eval`, zero `innerHTML`/`eval`).

### 2.2 Offline Air-Gapped Regulatory Workpaper (`argus_verify/ui/`)
- Remains 100% compatible with the **4-dependency pure-Python verifier wheel** (`0` Node/npm runtime dependency required for `argus verify --export-workpaper`).
- Preserves full No-JS semantic readability (`<a href="#...">` + CSS `:target` row illumination), `@media print` 10-year archival PDF fidelity, `@media (forced-colors: active)`, and `sha384` Subresource Integrity parity.

---

## 3. Modular Typography Specification (Full Visual Hierarchy + `tabular-nums`)

Artificial restrictions (`<= 3` font sizes and banning bold weights) are **retired (`ADR-021`, `ADR-023`)** so analysts immediately perceive page titles, KPI metrics, verdict banners, section headings, prose, and cryptographic digests at a glance:

1. **Font Stacks (Zero External CDN Requests):**
   - UI & Narrative Sans: `"Inter", ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`
   - Forensic Monospace (Amounts, Timestamps, Hashes, Rule IDs): `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace`
2. **Modular Scale Tokens:**
   - `--font-xs: 0.6875rem` (`11px`) — uppercase eyebrows, micro-tags, shortcut hints, compact graph labels.
   - `--font-sm: 0.75rem` (`12px`) — table cells, hex digests, UTC timestamps, character offsets, state tokens.
   - `--font-base: 0.875rem` (`14px`) — SAR narrative prose, claim statements, rule descriptions, workbench controls.
   - `--font-md: 1rem` (`16px`) — panel titles, drawer headings, callout headers.
   - `--font-lg: 1.25rem` (`20px`) — workspace headers and primary verdict summaries.
   - `--font-xl: 1.625rem` (`26px`) — KPI metric numerals and executive landing title.
3. **Full Semantic Weight Range (`400` / `500` / `600` / `700`):**
   - `400` regular for narrative prose and dense table cells;
   - `500` medium for interactive labels, table headers, and metadata keys;
   - `600` semibold for panel headers, verdict badges, and primary navigation items;
   - `700` bold for top-level titles, critical alert headers, and primary KPI figures.
4. **Tabular Numerals Mandate:** `font-variant-numeric: tabular-nums` MUST be applied to all tables, monetary figures, UTC timestamps, character offsets `[start..end)`, row counts, SLA timers, and hexadecimal digests.

---

## 4. Obsidian Slate & Archival Paper Palette, Elevation Depth & WCAG 2.2 AAA + APCA Contrast

### 4.1 Surface, Ink & Subtle Elevation Architecture
Both dark (**Obsidian Forensic Slate**) and light (**Archival Paper**) themes are engineered independently with perceptual luminance precision, crisp structural borders, refined corner radii (`4px`–`8px` in the Enterprise Workbench, `4px`–`6px` in upgraded workpapers), and subtle elevation shadows (`--shadow-sm`, `--shadow-md`, `--shadow-lg` for floating `Cmd+K` palettes, drawers, and graph popovers — zero garish neon glow):

| Role Token | Light Archival Paper | Dark Obsidian Slate | Purpose | Verified Contrast (Light / Dark) |
| :--- | :---: | :---: | :--- | :---: |
| `--bg-paper` | `#FAFAF8` | `#0E1116` | Canvas / app ground | Base ground |
| `--bg-surface` | `#FFFFFF` | `#151921` | Primary panel & card surface | Elevated panel |
| `--bg-elevated` | `#F4F5F7` | `#1C222D` | Interactive drawers, popovers, toolbar | Secondary layer |
| `--bg-subtle` | `#F3F4F2` | `#232A36` | Hover & quiet monochrome badge surface | Quiet structural surface |
| `--ink-primary` | `#111315` | `#ECEEF2` | Primary carbon / crisp slate ink | `17.8:1` / `15.1:1` (`AAA`) |
| `--ink-secondary` | `#4A5058` | `#9CA7B8` | Secondary `12px` metadata & digest ink | `8.1:1` / `7.6:1` (`AAA`) |
| `--border-hairline` | `#D6D8DC` | `#2A3240` | `1px solid` structural grid hairlines | Structural grid |
| `--border-interactive` | `#5C636D` | `#6E7B91` | Interactive control borders (`SC 1.4.11`) | `6.07:1` / `4.9:1` (`AA+`) |
| `--accent-primary` | `#1D4ED8` | `#60A5FA` | Active selection, graph trace focus, links | `6.7:1` / `7.2:1` (`AA+`/`AAA`) |
| `--highlight-ink` / `-bg` / `-border` | `#111315` / `#F7ECC8` / `#6B4400` | `#FDE68A` / `#2E2410` / `#F59E0B` | Active bidirectional Defractor proof-trace locus | `15.8:1` / `12.3:1` (`AAA`) |

### 4.2 Zero-Gaslighting 4-State Verdict Lattice & Dark-Cockpit Silence
Color MUST NEVER be the sole carrier of verification state. Every verdict pairs high-contrast color + distinct border geometry + crisp vector icon/protocol token, while routine nominal facts (`ELIGIBLE`, `CITED`, `TN`, `TP`, `IDENTICAL`) remain quiet monochrome so chromatic salience fires strictly on verdicts, open human obligations, bounded epistemic scopes, active trace selections, and integrity breaks:

| Verdict / Epistemic Role | Light Ink / Tint | Dark Ink / Tint | Contrast (Light / Dark) | Unique Border Geometry | Mandatory Protocol Token |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `TAMPERED_OR_FAILED` | `#8A1C1C` / `#FDF2F2` | `#FECACA` / `#2D1215` | `8.5:1` / `12.0:1` (`AAA`) | `4px double` | `[CRITICAL BREAK // TAMPERED_OR_FAILED]` |
| `MLRO_HOLE_OPEN` | `#6B4400` / `#FEF9EC` | `#FDE68A` / `#291D09` | `8.2:1` / `13.2:1` (`AAA`) | `2px dashed` | `[ACTION REQUIRED // MLRO_HOLE_OPEN]` |
| `VERIFIED_PENDING_REVIEW` / `BOUNDED_SCOPE` | `#1E3A5F` / `#F2F6FA` | `#BFDBFE` / `#122033` | `10.6:1` / `11.5:1` (`AAA`) | `2px dotted` (`1px dotted` badge) | `[UNAPPROVED DRAFT // VERIFIED_PENDING_REVIEW]` / `[SCOPE // ...]` |
| `VERIFIED_MLRO_APPROVED` | `#14532D` / `#F2F8F4` | `#BBF7D0` / `#0F291A` | `8.5:1` / `12.8:1` (`AAA`) | `1px solid` + `4px` inline-start rail | `[SEALED & SIGNED // VERIFIED_MLRO_APPROVED]` |
| `NOMINAL_FACT` *(Dark Cockpit)* | `#111315` / `#F3F4F2` | `#ECEEF2` / `#232A36` | `16.9:1` / `12.4:1` (`AAA`) | `1px solid --border-hairline` | `ELIGIBLE`, `HEAD`, `TN`, `TP`, `IDENTICAL` |

### 4.3 Purposeful Motion & Hard Ban on False Perceptual Claims (Machine-Checked)
- **Purposeful Motion Allowed:** Crisp, restrained `120ms`–`180ms` CSS transitions, skeleton loading states, live AI-to-Z3 verification progress indicators, and animated money-flow path emphasis are permitted and MUST honor `@media (prefers-reduced-motion: reduce)`.
- **Strictly Prohibited False-Claim & Security Anti-Patterns:**
  - External CDN stylesheets, scripts, or fonts (`cdn.jsdelivr`, `fonts.googleapis`, `unpkg.com`);
  - `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval(`, `new Function`, or unescaped HTML interpolation;
  - Frozen `"VERIFYING..."` (`data-webcrypto-state="PENDING"`) tokens in static No-JS SSR HTML (must report `NOT_RUN_NO_JS (SERVER_AUDITED)` until `SubtleCrypto` actively runs);
  - Confident `"Verified Totals"` labels or green `state-ok` `FINCEN_XML:VERIFIED` badges inside `TAMPERED_OR_FAILED` bundles, or green `state-ok` WebCrypto badges when any attached signature is `KEY_NOT_SUPPLIED` or browser-unverifiable pure `ML-DSA-65`;
  - Runnable offline sign-off commands or active `Copy Sign-Off CLI` buttons during an active Separation-of-Duties (`material_contributors`) conflict;
  - Fake client-side keyless "Approve" buttons without cryptographic signing.

---

## 5. Accessibility, Keyboard Forensics & Dual-Surface Parity (`HTML` / `web/` <-> `/md`)

1. **Keyboard-First Forensic Navigation:** `Cmd+K` / `/` search, `[` / `]` or `ArrowLeft` / `ArrowRight` span cycling, `J` jump-to-witness, `D` split-pane proof lens, and `Esc` clear selection.
2. **WCAG 2.2 AA/AAA Targets, Logical RTL, High-Contrast & Print Fidelity:** Every standalone interactive control enforces `>= 28px` height (`>= 44px` under `@media (pointer: coarse)`), tables emit `<th scope="col">` and explicit `aria-label`s, logical CSS properties support RTL/LTR `goAML` deployments, and `@media (forced-colors: active)`, `@media (prefers-contrast: more)`, `@media (prefers-reduced-motion: reduce)`, and `@media print` guarantee legibility everywhere.
3. **BiDi & Control-Character Spoofing Defense:** Even inside tampered bundles (`TAMPERED_OR_FAILED`), Unicode `Cf` format/BiDi/Tag characters and disallowed `Cc`/`Cs`/`Co` controls are rendered as visible `[U+XXXX]` markers.
4. **Single-Source `InspectorViewModel`, `CaMeL` Spotlighting `/md` & `31 U.S.C. § 5318(g)(2)` Confidentiality:** Both the Enterprise React Workbench (`web/`), SSR/offline HTML (`argus_verify/ui/`), and `/inspector/{id}/md` render exclusively from cryptographically verified `OfflineAuditReport` / `InspectorViewModel` structures — never trusting raw `manifest.json` self-reported status, with `0` privileged salts or private key PEMs anywhere on any public surface.
