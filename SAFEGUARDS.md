# `SAFEGUARDS.md` — Vital Harm-Linked Interlock Registry (`argus-verify`)

> **Why this file exists ("Leave it wiser"):** Every protection below exists to prevent a concrete,
> named human or operational harm — above all to **innocent people who were never asked to accept the
> risk** of an autonomous AML system. A stranger picking up this repository can see *why* each
> interlock exists, *where* it lives, *how* it is proven by adversarial break-testing, and *what*
> fails deterministically in CI/pre-commit (`scripts/pre_commit_guard.py`, Exit Code `2`) if any
> protection is ever silently weakened or removed.

## Active Vital Interlock Matrix (`SG-01` .. `SG-12`)

| Safeguard | Harm Rank | Harmed Population & Reversibility | Independent Enforcing Interlock | Runtime Proof-Test | Compliance Mutant |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SG-01** | H1 (Critical) | **Innocent counterparties & fraud victims** falsely reported as FinCEN `Party 33` suspects (**irreversible** once filed). | `argus_verify.fincen_xml::compile_fincen_sar_xml` (strict `subject_id` + explicit `co_subject_entity_ids` only; excludes `cited_entity_ids`). | `SG_FINCEN_PARTY33_NO_COLLATERAL_ACCUSE` | `M351` |
| **SG-02** | H1 (Critical) | **Innocent bank customers** accused via unapproved or `NO_SAR` FinCEN XML (**irreversible** once filed). | `argus_verify.fincen_xml::compile_fincen_sar_xml` + `argus_verify.goaml_xml::compile_goaml_str_xml` (hard stop on `disposition != SAR_ESCALATION_DRAFT` or open `TypedHole`). | `SG_FINCEN_PARTY33_NO_COLLATERAL_ACCUSE` | `M352` |
| **SG-03** | H1 (Critical) | **EU/FATF customers** whose unapproved STR XML leaks to untrusted AI agents over MCP (**irreversible** once submitted). | `argus_verify.mcp_server::ArgusMCPServer` (withholds `goaml_xml_b64` whenever unresolved `TypedHole`s exist; enforces `EmergencyHaltController`). | `SG_MCP_GOAML_OPEN_HOLE_WITHHELD` | `M353` |
| **SG-04** | H1 (Critical) | **Bank customers & MLRO reviewers** harmed by alert-fatigue rubber-stamp approvals or wrong-subject sign-off (**irreversible** once filed). | `argus_verify.ir_types::validate_hole_resolution_rationale` (`>= 16` chars, `>= 3` distinct words, anti-boilerplate) + `bundle.py` `--confirm-subject` readback + 24h expiring XML non-filing draft watermarks. | `SG_TYPED_HOLE_ANTI_RUBBER_STAMP` | `M354` |
| **SG-05** | H2 (Severe) | **Whistleblowers, victims, SAR subjects, institution** exposed via `31 U.S.C. § 5318(g)(2)` SAR tipping-off leak (**irreversible** felony disclosure). | `argus_verify.server::_principal_may_read_confidential_cases` (denies `PUBLIC_READ` & `VAULT_ADMIN` with `HTTP 403 BSA_CONFIDENTIAL_CASE_ACCESS_DENIED` on all non-showcase cases, diffs, replays, and runs). | `SG_CONFIDENTIALITY_AND_CASE_READ_GATE` | `M355` |
| **SG-06** | H1 / H3 (Critical) | **Customers & 3 a.m. operators** exposed to prompt-injected `azure_openai` runs or unstoppable SCITT sealing after halt/disconnect (**irreversible** once logged). | `argus_verify.server::_register_workbench_routes` (routes `azure_openai` through `SurgicalOrchestrator` CaMeL + `pi_TRACE` + `RunCancellationToken` + pre-seal halt barrier). | `SG_VITAL_EMERGENCY_HALT_LATCH` | `M356` |
| **SG-07** | H4 (High) | **Project owner / `$100` Azure budget** drained by `$0.00` unmapped-model cost bypass or unbounded concurrent LLM loops (**irreversible** once billed). | `argus_verify.llm_adapter::estimate_llm_call_cost_usd` (conservative `$15/$75` ceiling on unmapped paid models) + `argus_verify.emergency_halt::DailySpendCircuitBreaker` (`ARGUS_MAX_DAILY_LLM_SPEND_USD=5.00`). | `SG_FAIL_SAFE_LLM_COST_AND_SPEND_FUSE` | `M357` |
| **SG-08** | H2 / H4 (High) | **Cloud credentials & compute credits** exposed via cross-origin `202 Location` bearer-token forwarding, ambient `.env` harvesting, or non-deleting microVMs (**irreversible** credential leak / charges). | `argus_verify.docker_sandbox::DockerCloudSandboxClient` (`_assert_same_api_origin`, `on_timeout="delete"` only, `load_dotenv=False` default, full worst-case `timeout_seconds` concurrent reservation). | `SG_MICROVM_ORIGIN_AND_DELETE_LOCK` | `M358` |
| **SG-09** | H3 (Severe) | **3 a.m. operators & compliance teams** unable to stop runaway autonomous motion across workers or restarts (**irreversible** once sealed/disclosed). | `argus_verify.emergency_halt::EmergencyHaltController` (disk-latched `_EMERGENCY_HALT_LATCH.json`, fail-closed on corruption, Lane-0 `POST /v1/admin/emergency-halt`, two-factor `confirm_halt_id` resume). | `SG_VITAL_EMERGENCY_HALT_LATCH` | `M359` |
| **SG-10** | H5 (Systemic) | **Every downstream stakeholder** trusting a protection that silently stopped tripping in production. | `argus_verify.safeguard_monitor::run_safeguard_surveillance_self_test` + `argus_verify.server::_SidecarRuntime` (IEEE 603 online proof-test auto-latching `HTTP 503` Emergency Halt if any interlock fails to trip). | `SG_VITAL_EMERGENCY_HALT_LATCH` | `M360` |
| **SG-11** | H1 / H3 (Critical) | **Innocent customers & forensic investigators** exposed to extraction of tainted SAR bundles or premature destruction of vault salt evidence during an active incident (**irreversible** once filed or shredded). | `argus_verify.emergency_halt::IncidentQuarantineRegistry` + `argus_verify.bundle::_assert_extracted_bundle_not_quarantined` + `argus_verify.selective_disclosure::CustodianVaultManager` (`check_enclave_evidence_freeze_or_halt` + universal authenticated `INCIDENT_DECLARE_HALT` Mayday). | `SG_INCIDENT_MAYDAY_AND_TAINTED_QUARANTINE` | `M367` |
| **SG-12** | H1 / H2 (Critical) | **Affected customers, whistleblowers & compliance officers** harmed by felony `31 U.S.C. § 5318(g)(2)` SAR tipping-off leaks inside restoration notices or premature incident closeout leaving people unmended (**irreversible** disclosure / lingering harm). | `argus_verify.incident_response::IncidentCommanderController` (`_validate_customer_notice_zero_tipping_off` + 5-Gate Cold-Ember `close_incident_cold_ember` + anti-fixation single-change lock). | `SG_INCIDENT_CANDOR_5318_AND_COLD_EMBER_GATE` | `M370` |

## Machine-Enforced Registry (Checked by `scripts/pre_commit_guard.py`)

<!-- ARGUS-SAFEGUARDS-JSON-START -->
```json
[
  {
    "safeguard_id": "SG-01",
    "harm_rank": "H1",
    "harmed_population": "Innocent counterparties and fraud victims falsely accused as FinCEN Party 33 SAR subjects",
    "reversibility": "IRREVERSIBLE_ONCE_FILED",
    "enforcing_module": "argus_verify.fincen_xml",
    "enforcing_symbol": "compile_fincen_sar_xml",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg01_fincen_party33_excludes_victims_and_counterparties_and_supports_explicit_cosubject",
    "mutant_id": "M351",
    "runtime_probe_id": "SG_FINCEN_PARTY33_NO_COLLATERAL_ACCUSE",
    "what_it_blocks": "Sweeping non-subject cited_entity_ids (victims, employers, counterparties) into FinCEN ActivityPartyTypeCode 33"
  },
  {
    "safeguard_id": "SG-02",
    "harm_rank": "H1",
    "harmed_population": "Bank customers whose cleared NO_SAR or open-TypedHole drafts could be compiled into regulatory SAR/STR XML",
    "reversibility": "IRREVERSIBLE_ONCE_FILED",
    "enforcing_module": "argus_verify.fincen_xml",
    "enforcing_symbol": "validate_fincen_sar_xml",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg02_fincen_and_goaml_refuse_non_sar_and_open_typed_holes_plus_mcp_withholds_goaml",
    "mutant_id": "M352",
    "runtime_probe_id": "SG_FINCEN_PARTY33_NO_COLLATERAL_ACCUSE",
    "what_it_blocks": "Direct FinCEN/goAML XML compilation for non-SAR dispositions or unresolved MLRO TypedHoles"
  },
  {
    "safeguard_id": "SG-03",
    "harm_rank": "H1",
    "harmed_population": "EU and FATF bank customers whose unapproved goAML STR XML could be returned to untrusted MCP AI agents",
    "reversibility": "IRREVERSIBLE_ONCE_FILED",
    "enforcing_module": "argus_verify.mcp_server",
    "enforcing_symbol": "ArgusMCPServer",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg02_fincen_and_goaml_refuse_non_sar_and_open_typed_holes_plus_mcp_withholds_goaml",
    "mutant_id": "M353",
    "runtime_probe_id": "SG_MCP_GOAML_OPEN_HOLE_WITHHELD",
    "what_it_blocks": "Returning goaml_xml_b64 over MCP argus_seal_bundle while MLRO TypedHoles remain unresolved"
  },
  {
    "safeguard_id": "SG-04",
    "harm_rank": "H1",
    "harmed_population": "Innocent customers and MLRO officers exposed to alert-fatigue rubber-stamp approvals or wrong-subject filings",
    "reversibility": "IRREVERSIBLE_ONCE_FILED",
    "enforcing_module": "argus_verify.ir_types",
    "enforcing_symbol": "validate_hole_resolution_rationale",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg03_typed_hole_anti_rubber_stamp_and_structured_readback_confirm_subject",
    "mutant_id": "M354",
    "runtime_probe_id": "SG_TYPED_HOLE_ANTI_RUBBER_STAMP",
    "what_it_blocks": "Short or boilerplate TypedHole approval rationales, wrong-subject approval sign-off, and unwatermarked draft exceptions"
  },
  {
    "safeguard_id": "SG-05",
    "harm_rank": "H2",
    "harmed_population": "Whistleblowers, crime victims, SAR subjects, and institution under 31 U.S.C. 5318(g)(2) tipping-off law",
    "reversibility": "IRREVERSIBLE_ONCE_DISCLOSED",
    "enforcing_module": "argus_verify.server",
    "enforcing_symbol": "_principal_may_read_confidential_cases",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg04_public_read_and_vault_admin_blocked_from_live_customer_cases",
    "mutant_id": "M355",
    "runtime_probe_id": "SG_CONFIDENTIALITY_AND_CASE_READ_GATE",
    "what_it_blocks": "Exposing real sealed customer SAR narratives, diffs, replays, or orchestrator runs to PUBLIC_READ or VAULT_ADMIN"
  },
  {
    "safeguard_id": "SG-06",
    "harm_rank": "H1",
    "harmed_population": "Customers and 3 a.m. operators exposed to unisolated azure_openai prompts or unstoppable sealing after halt",
    "reversibility": "IRREVERSIBLE_ONCE_LOGGED",
    "enforcing_module": "argus_verify.server",
    "enforcing_symbol": "_register_workbench_routes",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg05_azure_openai_unified_surgical_orchestrator_caml_and_midflight_halt",
    "mutant_id": "M356",
    "runtime_probe_id": "SG_VITAL_EMERGENCY_HALT_LATCH",
    "what_it_blocks": "Bypassing CaMeL dual-plane isolation, pi_TRACE, or pre-seal cancellation barriers on live azure_openai investigations"
  },
  {
    "safeguard_id": "SG-07",
    "harm_rank": "H4",
    "harmed_population": "Project owner and $100 Azure Free Trial budget threatened by runaway LLM spend",
    "reversibility": "IRREVERSIBLE_ONCE_BILLED",
    "enforcing_module": "argus_verify.llm_adapter",
    "enforcing_symbol": "estimate_llm_call_cost_usd",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg06_unmapped_llm_model_ceiling_pricing_and_concurrent_daily_spend_fuse",
    "mutant_id": "M357",
    "runtime_probe_id": "SG_FAIL_SAFE_LLM_COST_AND_SPEND_FUSE",
    "what_it_blocks": "Unmapped paid LLM models failing open to $0.00 cost and concurrent requests exceeding ARGUS_MAX_DAILY_LLM_SPEND_USD"
  },
  {
    "safeguard_id": "SG-08",
    "harm_rank": "H2",
    "harmed_population": "Cloud account owners and microVM credentials exposed to cross-origin token theft or orphan VM billing",
    "reversibility": "IRREVERSIBLE_ONCE_EXFILTRATED",
    "enforcing_module": "argus_verify.docker_sandbox",
    "enforcing_symbol": "DockerCloudSandboxClient",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg07_microvm_same_origin_pinning_delete_only_and_concurrent_budget_lock",
    "mutant_id": "M358",
    "runtime_probe_id": "SG_MICROVM_ORIGIN_AND_DELETE_LOCK",
    "what_it_blocks": "Cross-origin 202 Location bearer exfiltration, ambient .env scraping, non-deleting microVMs, and concurrent compute over-booking"
  },
  {
    "safeguard_id": "SG-09",
    "harm_rank": "H3",
    "harmed_population": "3 a.m. operators and compliance officers needing an immediate crash-persistent kill switch over all motion",
    "reversibility": "IRREVERSIBLE_ONCE_LOGGED",
    "enforcing_module": "argus_verify.emergency_halt",
    "enforcing_symbol": "EmergencyHaltController",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg08_vital_emergency_halt_latch_crash_persistence_lane0_and_auto_trip",
    "mutant_id": "M359",
    "runtime_probe_id": "SG_VITAL_EMERGENCY_HALT_LATCH",
    "what_it_blocks": "Unstoppable autonomous mutations during an incident, accidental resume without confirm_halt_id, or restart clearing a halt"
  },
  {
    "safeguard_id": "SG-10",
    "harm_rank": "H5",
    "harmed_population": "Every downstream stakeholder relying on safeguards that could silently degrade during maintenance or runtime",
    "reversibility": "UNDETECTED_UNTIL_INCIDENT",
    "enforcing_module": "argus_verify.safeguard_monitor",
    "enforcing_symbol": "run_safeguard_surveillance_self_test",
    "trip_test": "tests/test_vital_safeguards_and_interlocks.py::test_sg08_vital_emergency_halt_latch_crash_persistence_lane0_and_auto_trip",
    "mutant_id": "M360",
    "runtime_probe_id": "SG_VITAL_EMERGENCY_HALT_LATCH",
    "what_it_blocks": "Running a sidecar whose vital interlocks have silently broken (auto-latches HTTP 503 Emergency Halt on self-test failure)"
  },
  {
    "safeguard_id": "SG-11",
    "harm_rank": "H1",
    "harmed_population": "Innocent customers and incident investigators threatened by filing quarantined bundles or shredding vault evidence mid-incident",
    "reversibility": "IRREVERSIBLE_ONCE_FILED_OR_SHREDDED",
    "enforcing_module": "argus_verify.bundle",
    "enforcing_symbol": "_assert_extracted_bundle_not_quarantined",
    "trip_test": "tests/test_incident_response_crucible.py::test_m367_m368_quarantine_blocks_fincen_goaml_mcp_cli_and_freezes_vault_shredding",
    "mutant_id": "M367",
    "runtime_probe_id": "SG_INCIDENT_MAYDAY_AND_TAINTED_QUARANTINE",
    "what_it_blocks": "Extracting FinCEN/goAML filing XML, approving, disclosing, or crypto-shredding vault salts for incident-quarantined bundles"
  },
  {
    "safeguard_id": "SG-12",
    "harm_rank": "H2",
    "harmed_population": "Affected customers, whistleblowers, and compliance teams harmed by 31 U.S.C. 5318(g)(2) notice leaks or premature incident closeout",
    "reversibility": "IRREVERSIBLE_ONCE_DISCLOSED",
    "enforcing_module": "argus_verify.incident_response",
    "enforcing_symbol": "IncidentCommanderController",
    "trip_test": "tests/test_incident_response_crucible.py::test_m369_m370_full_incident_lifecycle_anti_fixation_candor_5318_and_5gate_cold_ember",
    "mutant_id": "M370",
    "runtime_probe_id": "SG_INCIDENT_CANDOR_5318_AND_COLD_EMBER_GATE",
    "what_it_blocks": "Customer restoration notices containing SAR/FinCEN/314(b) tipping-off language and premature incident closeout before all people are made whole and restart/re-trigger proof passes"
  }
]
```
<!-- ARGUS-SAFEGUARDS-JSON-END -->
