export type VerdictState =
  | "VERIFIED_MLRO_APPROVED"
  | "MLRO_HOLE_OPEN"
  | "VERIFIED_PENDING_REVIEW"
  | "TAMPERED_OR_FAILED";

export type WorkspaceId =
  | "queue"
  | "graph"
  | "studio"
  | "sar"
  | "observatory";

export interface MorphismStep {
  id?: string;
  morphism_id?: string;
  label: string;
  status: string;
  detail?: string;
}

export interface OverviewCaseEntry {
  target_id: string;
  bundle_id: string;
  case_id: string;
  subject_id: string;
  revision_number: number;
  label: string;
  verdict: VerdictState;
  verdict_token: string;
  disposition: string;
  supersession_status: string;
  superseded_by_bundle_id: string | null;
  superseded_by_revision: number | null;
  is_showcase: boolean;
  totals_by_currency: Record<string, string>;
  unresolved_typed_hole_count: number;
  tx_count: number;
  entity_count: number;
  span_count: number;
  compiled_at_utc: string | null;
  first_failing_morphism: string | null;
  morphism_chain: MorphismStep[];
}

export interface WorkbenchOverviewResponse {
  deployment_profile: string;
  cloud_capabilities: {
    cloud_provider?: "gcp" | "azure" | "local";
    gcp_kms_configured?: boolean;
    gcp_pqc_hybrid_active?: boolean;
    vertex_gemini_configured?: boolean;
    vertex_gemini_model?: string;
    gcp_worm_bucket_configured?: boolean;
    azure_key_vault_configured: boolean;
    azure_openai_configured: boolean;
    azure_openai_deployment: string;
    nebius_glm54_configured?: boolean;
    nebius_glm54_model?: string;
    docker_cloud_sandbox_configured?: boolean;
    persistent_storage_active: boolean;
    smt_z3_available: boolean;
  };
  posture: Record<string, unknown>;
  canary: {
    total_cases: number;
    true_negatives: number;
    true_positives: number;
    false_positives: number;
    false_negatives: number;
    passed: boolean;
  };
  cases: OverviewCaseEntry[];
}

export interface GraphNode {
  id: string;
  label: string;
  owners: string[];
  owner_names: string[];
  entity_type: string;
  country: string;
  role: "SUBJECT" | "COUNTERPARTY" | "EXTERNAL";
  tx_count: number;
  has_cited_tx: boolean;
  has_ineligible_tx: boolean;
  tier: number;
  inflow_by_currency: Record<string, string>;
  outflow_by_currency: Record<string, string>;
  x: number;
  y: number;
}

export interface GraphEdge {
  id: string;
  dom_id: string;
  source: string;
  target: string;
  gross_amount: string;
  net_amount: string;
  currency: string;
  payment_format: string;
  event_at: string;
  eligible: boolean;
  ineligible_reason: string | null;
  cited: boolean;
  record_digest: string;
  fx_counter_currency: string | null;
  fx_counter_amount: string | null;
}

export interface TimelineEvent {
  tx_id: string;
  event_at: string;
  source: string;
  target: string;
  net_amount: string;
  currency: string;
  eligible: boolean;
  cited: boolean;
  payment_format: string;
}

export interface GraphEntity {
  entity_id: string;
  name: string;
  entity_type: string;
  country: string | null;
  is_subject: boolean;
}

export interface WorkbenchGraphPayload {
  nodes: GraphNode[];
  edges: GraphEdge[];
  timeline: TimelineEvent[];
  statutory_floor_usd: string;
  near_miss_band_usd: [string, string];
  entities: GraphEntity[];
}

export interface ProofSpan {
  span_id: string;
  section: string;
  span_start: number;
  span_end: number;
  rendered_text: string;
  source_kind: string;
  summary_label: string;
  primary_anchor_id: string;
  linked_tx_ids: string[];
  linked_claim_ids: string[];
  linked_rule_ids: string[];
  hole_id: string | null;
  verified_binding: boolean;
}

export interface NarrativeSegment {
  text: string;
  span: ProofSpan | null;
}

export interface NarrativeSection {
  section: string;
  raw_text: string;
  spans: ProofSpan[];
  segments?: NarrativeSegment[];
}

export interface TypedHoleVM {
  hole_id: string;
  dom_id: string;
  hole_kind: string;
  section: string;
  summary: string;
  required_approver_role: string;
  statutory_basis: string | null;
  is_resolved: boolean;
  resolved_by: string | null;
  resolution_rationale: string | null;
}

export interface PolicyRuleVM {
  rule_id: string;
  dom_id: string;
  effect: string;
  citation: string;
  description: string;
  currency: string | null;
  triggered: boolean;
}

export interface WitnessCosignatureEnvelope {
  witness_id: string;
  witness_public_key_pem?: string | null;
  cosig_digest?: string | null;
  signature?: Record<string, unknown> | null;
}

export interface WebCryptoEnvelope {
  payload_digest?: string | null;
  compiler_signature?: string | Record<string, unknown> | null;
  compiler_public_key_pem?: string | null;
  approval_payload_digest?: string | null;
  approval_digest?: string | null;
  reviewer_signature?: string | Record<string, unknown> | null;
  reviewer_public_key_pem?: string | null;
  audit_receipt_payload_digest?: string | null;
  receipt_digest?: string | null;
  receipt_signature?: string | Record<string, unknown> | null;
  archive_security_error?: string | null;
  sql_proof_digest?: string | null;
  sql_proof_signature?: string | Record<string, unknown> | null;
  sql_public_key_pem?: string | null;
  settlement_anchor_digest?: string | null;
  settlement_anchor_signature?: string | Record<string, unknown> | null;
  settlement_public_key_pem?: string | null;
  intake_mapping_digest?: string | null;
  intake_mapping_signature?: string | Record<string, unknown> | null;
  intake_public_key_pem?: string | null;
  agent_trace_digest?: string | null;
  agent_trace_signature?: string | Record<string, unknown> | null;
  agent_trace_public_key_pem?: string | null;
  witness_cosignatures?: WitnessCosignatureEnvelope[];
}

export interface WorkbenchViewModel {
  verdict: VerdictState;
  verdict_token: string;
  verdict_guidance?: string;
  first_failing_morphism: string | null;
  trusted_verdict_commitment_sha256: string;
  morphism_chain: MorphismStep[];
  material_contributors?: string[];
  panel_sql_ledger: {
    ledger_namespace: string;
    ledger_digest: string;
    sql_proof_status: string;
    settlement_anchor_status: string;
    intake_mapping_status: string;
    reconciliation_status: string;
    settlement_rails?: string[];
    camt053_conservation?: string | null;
    fedwire_imad_range?: string | null;
    sql_violation_codes?: string[];
    transactions: GraphEdge[];
  };
  panel_policy_matrix: {
    policy_id: string | null;
    policy_version: string | null;
    policy_digest: string | null;
    policy_status: string;
    rules: PolicyRuleVM[];
  };
  panel_governance: {
    smt_status: string | null;
    smt_unsat_core: string[];
    smt_triggered_rule_ids: string[];
    smt_witness_event_ids: string[];
    material_contributors: string[];
    unresolved_typed_hole_count: number;
    typed_holes: TypedHoleVM[];
    mlro_signoff_cli_template: string;
    ingestion_contract: string;
    claim_ir_status: string;
    claim_ir_digest: string | null;
    agent_trace_status: string;
    agent_trace_step_count: number;
    agent_trace_red_flag_count: number;
  };
  panel_narrative_tour: {
    computed_totals_by_currency: Record<string, string>;
    all_spans: ProofSpan[];
    sections: NarrativeSection[];
  };
  panel_crypto_cose: {
    bundle_id: string;
    case_id: string;
    subject_id: string;
    revision_number: number;
    disposition: string;
    compiled_at_utc: string | null;
    proposer_model: string;
    payload_digest: string | null;
    compiler_key_id: string | null;
    compiler_signature_status: string;
    reviewer_id: string | null;
    reviewer_signature_status: string;
    scitt_log_status: string;
    witness_quorum_status: string;
    fincen_xml_status: string;
    fincen_whole_dollar_total: string | null;
    bsa_tipping_off_redacted: boolean;
    audit_errors: string[];
  };
  webcrypto_envelope?: WebCryptoEnvelope;
}

export interface WorkbenchCaseResponse {
  target_id: string;
  view_model: WorkbenchViewModel;
  graph: WorkbenchGraphPayload;
  revisions: {
    revision_number: number;
    supersession_status: string;
    supersedes_bundle_id: string | null;
    superseded_by_bundle_id: string | null;
  };
  links: {
    inspector_html: string;
    inspector_md: string;
  };
}

export interface DomainCryptoAuditResult {
  domain: string;
  label: string;
  status: "VERIFIED" | "FAILED" | "KEY_NOT_SUPPLIED" | "NOT_ATTACHED" | "PQC_SERVER_ONLY";
  detail: string;
  reason?: string;
}

export interface EmergencyHaltState {
  halted: boolean;
  halt_id: string | null;
  halted_at_utc: string | null;
  halted_by: string | null;
  reason: string | null;
  source: string | null;
  resumed_at_utc?: string | null;
  resumed_by?: string | null;
  resume_reason?: string | null;
  state_digest?: string;
}

export interface DailySpendSnapshot {
  utc_date: string;
  max_daily_usd: string;
  spent_today_usd: string;
  active_reserved_usd: string;
  remaining_usd: string;
  call_count: number;
  tripped: boolean;
}

export interface SafeguardCheckItem {
  safeguard_id: string;
  harm_prevented: string;
  tripped_as_expected: boolean;
  duration_ms: number;
  detail: string;
}

export interface SafeguardsTelemetryResponse {
  surveillance: {
    all_healthy: boolean;
    passed_count: number;
    total_count: number;
    checked_at_utc: string;
    total_duration_ms: number;
    checks: SafeguardCheckItem[];
    report_digest: string;
  };
  emergency_halt: EmergencyHaltState;
  daily_llm_spend: DailySpendSnapshot;
}

export interface EvidenceDocumentInput {
  doc_id: string;
  source_authenticated_tag:
    | "UNTRUSTED_MEMO"
    | "UNTRUSTED_INTERNAL_EMAIL"
    | "AUTHENTICATED_INSTITUTIONAL_DOSSIER"
    | "AUTHENTICATED_314A_CHANNEL";
  reliability: "UNTRUSTED" | "LOW" | "MEDIUM" | "HIGH";
  raw_text: string;
}

export interface OrchestrationStageEvent {
  stage_id: string;
  agent_role: string;
  round_number: number;
  status: string;
  brief_digest: string;
  output_digest: string | null;
  reasoning_digest: string | null;
  tokens_used: number;
  cost_usd: string;
  duration_ms: string | number;
  detail: string;
  recorded_at_utc: string;
}

export interface InvestigateResult {
  verified: boolean;
  proposer_mode: string;
  bundle_id?: string;
  case_id: string;
  disposition: string;
  payload_digest?: string;
  smt_status?: string;
  elapsed_ms: number;
  workbench_case_url?: string;
  attempts: { attempt: number; passed: boolean; violation_codes: string[] }[];
  violations?: { code: string; field?: string; severity?: string; message: string }[];
  run_id?: string;
  terminal_status?: string;
  orchestration_mode?: string;
  total_tokens?: number;
  total_cost_usd?: string;
  prompt_injection_detected?: boolean;
  admissible_signal_count?: number;
  rejected_signal_count?: number;
  can_takeover?: boolean;
  stages?: OrchestrationStageEvent[];
  run_record?: Record<string, unknown>;
}

export interface Faq4ClearResult {
  cleared: boolean;
  bundle_id?: string;
  case_id?: string;
  disposition?: string;
  payload_digest?: string;
  elapsed_ms?: number;
  tokens_used?: number;
  workbench_case_url?: string;
  detail?: string;
}

export type IncidentSeverity = "SEV-1" | "SEV-2" | "SEV-3";

export interface VaultKekPortabilitySummary {
  durable_state_mounted: boolean;
  kek_custody_mode: string;
  portable_for_dr: boolean;
  risk_level: string;
  remediation: string;
}

export interface IncidentHypothesisItem {
  hypothesis_id: string;
  statement: string;
  falsifying_test: string;
  proposed_by: string;
  proposed_at_utc: string;
  status: "OPEN" | "CONFIRMED" | "REFUTED" | "SUPERSEDED";
  evidence_summary?: string | null;
  evidence_digest?: string | null;
  updated_by?: string | null;
  updated_at_utc?: string | null;
}

export interface IncidentActionItem {
  action_id: string;
  action_kind: string;
  description: string;
  actor_id: string;
  evidence_basis: string;
  worse_than_doing_nothing_check: string;
  rollback_plan?: string | null;
  status: "IN_PROGRESS" | "COMPLETED" | "FAILED";
  proposed_at_utc: string;
  completed_at_utc?: string | null;
  observed_outcome?: string | null;
}

export interface IncidentCommunicationItem {
  notice_id: string;
  audience: "AFFECTED_CUSTOMER_NOTICE" | "SUPERVISORY_MLRO_EXAMINER_NOTICE";
  issued_by: string;
  issued_at_utc: string;
  known_facts: string;
  unknown_facts: string;
  remediation_taken: string;
  next_update_at_utc: string;
  contact_channel: string;
  tipping_off_guard_passed?: boolean;
  notice_digest: string;
}

export interface IncidentRecord {
  incident_id: string;
  severity: IncidentSeverity;
  status: string;
  declared_by: string;
  declared_role: string;
  detected_at_utc: string;
  first_harm_at_utc: string;
  harm_stopped_at_utc?: string | null;
  symptom_summary: string;
  harmed_population: string;
  linked_halt_id?: string | null;
  command_roles: Record<string, string | null>;
  hypotheses: IncidentHypothesisItem[];
  actions: IncidentActionItem[];
  communications: IncidentCommunicationItem[];
  blast_radius_par?: {
    affected_records: Record<string, unknown>[];
    unique_subject_ids: string[];
    par_digest: string;
  } | null;
  remediations: Record<string, Record<string, unknown>>;
  restart_and_retrigger_proof?: Record<string, unknown> | null;
  closeout_certificate?: Record<string, unknown> | null;
  record_digest: string;
}

export interface IncidentListResponse {
  incidents: IncidentRecord[];
  active_count: number;
  quarantine: {
    active_quarantined_bundles: number;
    active_evidence_freezes: string[];
  };
  emergency_halt: EmergencyHaltState;
}

export interface IncidentSentinelResponse {
  sentinel_enabled: boolean;
  auto_containment_count: number;
  max_auto_containments: number;
  handover_to_role: string;
  findings_count: number;
  findings: { severity: string; symptom: string; harmed_population: string; auto_halt: boolean }[];
  advisory_warnings: string[];
  auto_declared_incident_id?: string | null;
  last_auto_incident_id?: string | null;
}
