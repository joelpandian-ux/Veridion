// Thin client for the UECP edge API.

import { getToken } from "./auth";
import { runtimeConfig } from "./config";

export const apiUrl = (): string => runtimeConfig().apiUrl;

export class Unauthorized extends Error {}
export class Forbidden extends Error {}

export interface Me {
  subject: string;
  email: string | null;
  tenant_id: string;
  kind: "user" | "client";
  roles: string[];
  permissions: string[];
}

export interface ApiClient {
  client_id: string;
  tenant_id: string;
  name: string;
  roles: string[];
  created_at: string;
  created_by: string;
  disabled: boolean;
  client_secret?: string;
}

export interface Conflict {
  kind: string;
  policies: string[];
  message: string;
}

export interface PreviewResult {
  conflicts: Conflict[];
  replayed: number;
  changed: number;
  changes: {
    evaluation_id: string;
    recorded_at: string;
    object: string;
    before: Decision;
    after: Decision;
    violations_after: string[];
  }[];
}

export type Decision =
  | "ALLOW_COMMIT"
  | "QUARANTINE_APPROVAL_REQUIRED"
  | "HARD_BLOCK"
  | "ALLOW_WITH_REDACTION";

export interface EvaluationSummary {
  evaluation_id: string;
  recorded_at: string;
  kind: "firewall.evaluation" | "mcp.tool_intercept";
  decision: Decision;
  policy_decision: Decision;
  autonomy_level: "L1" | "L2" | "L3";
  latency_ms: number | null;
  violated_policies: string[];
  adjusted_policies: string[];
  approval_ticket_id: string | null;
  object: string;
  tool: string | null;
  actor: string | null;
  title: string;
  value_usd: number | null;
  margin_pct: number | null;
  reason?: string | null;
  adjusted_arguments?: Record<string, unknown> | null;
}

export interface ApprovalTicket {
  approval_ticket_id: string;
  tenant_id: string;
  evaluation_id: string;
  routed_to: string[];
  policy_ids: string[];
  status: "PENDING" | "APPROVED" | "REJECTED";
  created_at: string;
  decided_by: string | null;
  decided_at: string | null;
  reason: string | null;
}

export interface Policy {
  policy_id: string;
  type: string;
  object: string;
  rule_name: string;
  severity: string;
  scope: Record<string, string>;
  params: Record<string, number>;
  approvers: string[];
  explanation: string;
}

export interface PolicySet {
  tenant_id: string;
  version: number;
  fail_mode: "open" | "closed";
  policies: Policy[];
  price_increment: string;
  tools: Record<string, { max_level: string; l3_max_value_usd: string | null; l2_approvers: string[] }>;
  rego_ref: string;
  conflicts: Conflict[];
}

export interface PolicyVersion {
  version: number;
  content_hash: string;
  published_by: string;
  published_at: string;
  note: string | null;
  active: boolean;
}

export interface CompileIssue {
  level: "error" | "warning";
  code: string;
  message: string;
}

export interface CompiledRule {
  index: number;
  extracted: {
    rule_type: string;
    title: string;
    threshold_pct: number | null;
    severity: string;
    approvers: string[];
    exceptions: string[];
    effective_from: string | null;
    effective_to: string | null;
    source_quote: string;
    confidence: string;
  };
  issues: CompileIssue[];
  policy: (Policy & { effective_from?: string | null; effective_to?: string | null }) | null;
  replaces: string | null;
  tests: { case: string; expect_violation: boolean; violated: boolean; passed: boolean }[];
}

export interface PolicyDraftSummary {
  draft_id: string;
  status: "DRAFT" | "APPROVED" | "REJECTED";
  created_at: string;
  created_by: string;
  filename: string;
  extractor: string;
  base_version: number;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_note: string | null;
  published_version: number | null;
  summary: { extracted: number; compiled: number; rejected: number; warnings: number; tests_failed: number };
}

export interface PolicyDraftFull extends Omit<PolicyDraftSummary, "summary"> {
  document_sha256: string;
  document_text: string;
  signature: { key_id: string; signature: string; signed: Record<string, unknown> } | null;
  result: {
    summary: PolicyDraftSummary["summary"];
    rules: CompiledRule[];
    unsupported_statements: string[];
    conflicts: Conflict[];
    impact: Partial<PreviewResult> & { error?: string };
  };
}

export interface AuditVerify {
  entries: number;
  intact: boolean;
  first_broken_seq: number | null;
  merkle_root: string;
}

export interface MappingSuggestion {
  target: string;
  source: string | null;
  confidence: number;
  reason: string;
  transform: string | null;
  lookup_table: string | null;
  proposer: string;
}

export interface SuggestResult {
  fields: { name: string; type: string }[];
  suggestions: MappingSuggestion[];
  proposer: string;
  note: string | null;
  draft_spec_yaml: string;
}

export interface CsvSource {
  kind: "csv";
  filename: string;
  text: string;
}

export interface PreviewMapping {
  rows: number;
  objects: unknown[];
  errors: { record: string; errors: string[] }[];
}

export type Category = "margin_leakage_usd" | "credit_overexposure_usd" | "discount_overage_usd";

export interface ReportTotals extends Record<Category, number> {
  quotes_evaluated: number;
  quotes_flagged: number;
  revenue_evaluated_usd: number;
  revenue_flagged_usd: number;
  would_have_been: Record<string, number>;
}

export interface GroupRow extends Partial<Record<Category, number>> {
  key: string;
  label?: string;
  quotes: number;
  impact_usd?: number;
  category?: Category | "other";
}

export interface Offender extends Record<Category, number> {
  native_id: string;
  brand_code: string;
  channel: string;
  actor_type: string;
  actor: string;
  gross_revenue_usd: number;
  gross_margin_pct: number;
  would_have_been: Decision;
  violations: { policy_id: string; rule_name: string; message: string; impact_usd: number }[];
}

export interface LeakageReport {
  tenant_id: string;
  policy_set_version: number;
  as_of: string;
  generated_at: string;
  records_read: number;
  mapping_errors: { record: string; errors: string[] }[];
  mapping_error_count: number;
  engine_errors: number;
  totals: ReportTotals;
  by_policy: GroupRow[];
  by_brand: GroupRow[];
  by_channel: GroupRow[];
  by_actor_type: GroupRow[];
  by_actor: GroupRow[];
  top_offenders: Offender[];
  note: string;
}

export interface DiscoveryRunSummary {
  run_id: string;
  created_at: string;
  created_by: string;
  source: Record<string, string>;
  policy_set_version: number;
  totals: ReportTotals;
  mapping_error_count: number;
}

export interface DiscoveryRun {
  run_id: string;
  created_at: string;
  created_by: string;
  source: Record<string, string>;
  spec_yaml: string;
  report: LeakageReport;
}

export interface RunInput {
  source: CsvSource;
  spec_yaml: string;
  lookups?: Record<string, Record<string, unknown>>;
}

export interface LineageNode {
  id: string;
  type: string;
  label: string;
  detail: Record<string, unknown>;
  entry_hash: string | null;
  recorded_at: string | null;
}

export interface Lineage {
  evaluation_id: string;
  nodes: LineageNode[];
  edges: { source: string; target: string; relation: string }[];
}

export interface Golden {
  uecp_id: string;
  kind: string;
  name: string;
  keys: Record<string, string>;
  source_refs: { vendor: string; instance: string; native_id: string; name: string }[];
  evidence: { a: string; b: string; score: number; reasons: string[] }[];
}

export interface Resolution {
  resolution_id: string;
  kind: "party" | "sku";
  created_at: string;
  created_by: string;
  decisions: { a: string; b: string; same: boolean; by: string }[];
  result: {
    golden: Golden[];
    review: { a: string; b: string; score: number; reasons: string[] }[];
    summary: { source_records: number; golden_records: number; merged: number; needs_review: number };
  };
}

export interface EntityRecordIn {
  vendor: string;
  instance?: string;
  native_id: string;
  name: string;
  country?: string;
  keys?: Record<string, string>;
}

export interface Variance {
  periods: { base: string[]; current: string[] };
  base: { quotes: number; margin_usd: number; revenue_usd: number };
  current: { quotes: number; margin_usd: number; revenue_usd: number };
  change_usd: number;
  effects: Record<string, number>;
  price_effect_by_actor: { key: string; price_effect_usd: number }[];
  price_effect_by_actor_type: { key: string; price_effect_usd: number }[];
  price_effect_by_cause: { key: string; price_effect_usd: number }[];
  largest_price_effects: { native_id: string; actor: string; uecp_sku_id: string; price_effect_usd: number; cause: string }[];
  excluded_quotes: { base: number; current: number; why: string };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const res = await fetch(`${apiUrl()}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...init?.headers,
    },
    cache: "no-store",
  });
  if (res.status === 401) throw new Unauthorized("Your session has expired. Sign in again.");
  if (res.status === 403) throw new Forbidden((await res.json()).detail ?? "Not allowed");
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`${res.status} ${res.statusText}: ${text}`);
  }
  return (await res.json()) as T;
}

async function requestText(path: string): Promise<string> {
  const token = getToken();
  const res = await fetch(`${apiUrl()}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    cache: "no-store",
  });
  if (res.status === 401) throw new Unauthorized("Your session has expired. Sign in again.");
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.text();
}

export interface EdgeNode {
  edge_id: string;
  last_seen: string;
  online: boolean;
  bundle_version: number | null;
  bundle_behind: number | null;
  bundle_expires_at: string | null;
  chain_head_seq: number;
  chain_head_hash: string | null;
  decisions: Record<string, number>;
  anomalies: string[];
}

export interface ArchiveReport {
  segments: { key: string; first_seq: number; last_seq: number; entries: number; sealed_at: string; retain_until: string }[];
  sealed_through_seq: number;
  chain_head_seq: number;
  unsealed: number;
  intact: boolean;
  problems: string[];
  sink: { kind: string; worm: string; bucket?: string; root?: string };
}

export interface PromoItem {
  uecp_sku_id: string;
  list_price: number;
  promo_price: number;
  currency: string;
  landed_cost_usd: number;
  net_margin_pct: number;
  map_price?: number;
}

export interface PromoSimulation {
  channel_take_rate_pct: number;
  items: PromoItem[];
  min_net_margin_pct: number;
  worst_sku: string;
  map_undercut_count: number;
  max_discount_for_margin_pct: number | null;
  max_discount_for_map_pct: number | null;
  suggested_max_discount_pct: number | null;
}

export interface SettlementVariance {
  payout_id: string;
  component: string;
  cause: string;
  variance: number;
  variance_usd: number;
  currency: string;
  detail: string;
  resolution: "auto_cleared" | "escalated";
  journal?: { status: string; lines: { account: string; debit: number; credit: number }[] };
  remediation_workflow?: { approval_ticket_id: string; routed_to: string[] };
}

export interface SettlementRun {
  summary: {
    payouts: number;
    tied_out: number;
    variances: number;
    auto_cleared: number;
    escalated: number;
    auto_cleared_pct: number;
    auto_cleared_usd: number;
    escalated_usd: number;
  };
  variances: SettlementVariance[];
}

export interface EcoPlant {
  plant: string;
  old_component_on_hand: number;
  stock_value_usd: number;
  daily_usage: number;
  days_of_stock: number | null;
  open_pos: string[];
  proposed_action: string;
  proposed_effective_date: string;
}

export interface EcoSimulation {
  bom_revision: string | null;
  safety_critical: boolean;
  total_stock_value_usd: number;
  open_po_count: number;
  plants: EcoPlant[];
}

export interface RebateReport {
  suppliers: {
    uecp_party_id: string;
    supplier: string;
    subsidiaries: string[];
    vendor_records: number;
    combined_spend_usd: number;
    rebate_earned_separately_usd: number;
    rebate_if_consolidated_usd: number;
    consolidated_tier_pct: number;
    missed_rebate_usd: number;
  }[];
  total_missed_rebate_usd: number;
}

export interface RebalanceProposal {
  uecp_sku_id: string;
  supplying_plant?: string;
  receiving_plant: string;
  quantity?: number;
  transfer_price_usd?: number;
  unfilled_quantity?: number;
  note?: string;
}

export interface RecallRecord {
  recall_id: string;
  lot_number: string;
  reason: string;
  issued_by: string;
  issued_at: string;
  plan: {
    locations: number;
    units: Record<string, number>;
    inventory_blocks: { location: string; qty: number; system: string }[];
    rma_tickets: { location: string; qty: number }[];
    patient_outreach: { clinic: string; assignee: string; patient_token: string; procedure: string }[];
    trace_ms: number;
  };
  audit_vault_entry_hash: string;
}

export interface ComplianceControl {
  control_id: string;
  title: string;
  soc2: string[];
  iso27001_2022: string[];
  status: "pass" | "fail" | "manual";
  evidence: string;
}

export interface ComplianceEvidence {
  generated_at: string;
  policy_set_version: number;
  summary: Record<"pass" | "fail" | "manual", number>;
  controls: ComplianceControl[];
}

export const api = {
  me: () => request<Me>("/v1/me"),
  simulateEco: (body: Record<string, unknown>) =>
    request<EcoSimulation>("/v1/manufacturing/eco/simulate", { method: "POST", body: JSON.stringify(body) }),
  rebatesSample: () =>
    request<RebateReport>("/v1/manufacturing/rebates", { method: "POST", body: JSON.stringify({ sample: true }) }),
  rebalance: () =>
    request<{ transfer_markup_pct: number; cover_days: number; proposals: RebalanceProposal[] }>(
      "/v1/manufacturing/rebalance",
    ),
  recalls: () => request<RecallRecord[]>("/v1/healthcare/recalls"),
  issueRecall: (lot_number: string, reason: string) =>
    request<RecallRecord>("/v1/healthcare/recalls", { method: "POST", body: JSON.stringify({ lot_number, reason }) }),
  redactPhi: (body: { fhir?: unknown; hl7?: string }) =>
    request<{ fhir?: unknown; hl7?: string; phi_fields: string[] }>("/v1/healthcare/phi/redact", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  complianceEvidence: () => request<ComplianceEvidence>("/v1/compliance/evidence"),
  edgeNodes: () => request<{ current_bundle_version: number | null; nodes: EdgeNode[] }>("/v1/edge/nodes"),
  archive: () => request<ArchiveReport>("/v1/audit/archive"),
  sealArchive: () => request<{ sealed: unknown[] }>("/v1/audit/archive/seal", { method: "POST" }),
  simulatePromo: (body: { brand_code: string; channel: string; discount_pct: number; sku_ids: string[] }) =>
    request<PromoSimulation>("/v1/retail/promotions/simulate", {
      method: "POST",
      body: JSON.stringify({ promo_id: "what-if", ...body }),
    }),
  reconcileSample: () =>
    request<SettlementRun>("/v1/retail/settlements/reconcile", {
      method: "POST",
      body: JSON.stringify({ sample: true }),
    }),
  devLogin: (email: string, tenant_id: string, roles: string[]) =>
    request<{ access_token: string }>("/v1/dev/login", {
      method: "POST",
      body: JSON.stringify({ email, tenant_id, roles }),
    }),
  evaluations: (limit = 100) => request<EvaluationSummary[]>(`/v1/evaluations?limit=${limit}`),
  approvals: (status?: ApprovalTicket["status"]) =>
    request<ApprovalTicket[]>(`/v1/approvals${status ? `?status=${status}` : ""}`),
  decide: (ticketId: string, approve: boolean, reason: string) =>
    request<ApprovalTicket>(`/v1/approvals/${encodeURIComponent(ticketId)}/decision`, {
      method: "POST",
      body: JSON.stringify({ approve, reason: reason || null }),
    }),
  policies: () => request<PolicySet>("/v1/policies"),
  policyVersions: () => request<PolicyVersion[]>("/v1/policies/versions"),
  activate: (version: number) =>
    request<PolicyVersion>(`/v1/policies/versions/${version}/activate`, { method: "POST" }),
  preview: (policy_set: unknown) =>
    request<PreviewResult>("/v1/policies/preview", {
      method: "POST",
      body: JSON.stringify({ policy_set }),
    }),
  publish: (policy_set: unknown, note: string) =>
    request<PolicyVersion>("/v1/policies", {
      method: "POST",
      body: JSON.stringify({ policy_set, note: note || null }),
    }),
  compile: (filename: string, payload: { text?: string; content_b64?: string }) =>
    request<PolicyDraftFull>("/v1/policies/compile", {
      method: "POST",
      body: JSON.stringify({ filename, ...payload }),
    }),
  drafts: () => request<PolicyDraftSummary[]>("/v1/policies/drafts"),
  draft: (id: string) => request<PolicyDraftFull>(`/v1/policies/drafts/${encodeURIComponent(id)}`),
  reviewDraft: (id: string, approve: boolean, note: string) =>
    request<PolicyDraftFull>(`/v1/policies/drafts/${encodeURIComponent(id)}/review`, {
      method: "POST",
      body: JSON.stringify({ approve, note: note || null }),
    }),
  clients: () => request<ApiClient[]>("/v1/clients"),
  createClient: (name: string, roles: string[]) =>
    request<ApiClient>("/v1/clients", { method: "POST", body: JSON.stringify({ name, roles }) }),
  disableClient: (id: string) =>
    request<ApiClient>(`/v1/clients/${encodeURIComponent(id)}/disable`, { method: "POST" }),
  revokeClientTokens: (id: string) =>
    request<ApiClient>(`/v1/clients/${encodeURIComponent(id)}/revoke-tokens`, { method: "POST" }),
  verify: () => request<AuditVerify>("/v1/audit/verify"),
  suggestMapping: (source: CsvSource, use_claude: boolean) =>
    request<SuggestResult>("/v1/connectors/suggest-mapping", {
      method: "POST",
      body: JSON.stringify({ source, source_object: "Quote", group_by: "Id", use_claude }),
    }),
  previewMapping: (input: RunInput) =>
    request<PreviewMapping>("/v1/connectors/preview", { method: "POST", body: JSON.stringify(input) }),
  startRun: (input: RunInput) =>
    request<DiscoveryRun>("/v1/discovery/runs", { method: "POST", body: JSON.stringify(input) }),
  runs: () => request<{ runs: DiscoveryRunSummary[] }>("/v1/discovery/runs").then((r) => r.runs),
  run: (id: string) => request<DiscoveryRun>(`/v1/discovery/runs/${encodeURIComponent(id)}`),
  lineage: (id: string) => request<Lineage>(`/v1/lineage/${encodeURIComponent(id)}`),
  entities: (kind: "party" | "sku") => request<Resolution>(`/v1/entities/${kind}`),
  resolveEntities: (kind: "party" | "sku", records: EntityRecordIn[], replace: boolean) =>
    request<Resolution>("/v1/entities/resolve", {
      method: "POST",
      body: JSON.stringify({ kind, records, replace }),
    }),
  reviewMatch: (kind: "party" | "sku", a: string, b: string, same: boolean) =>
    request<Resolution>(`/v1/entities/${kind}/review`, {
      method: "POST",
      body: JSON.stringify({ a, b, same }),
    }),
  variance: (q: { base_from: string; base_to: string; current_from: string; current_to: string }) =>
    request<Variance>(`/v1/variance?${new URLSearchParams(q).toString()}`),
  auditExport: (from: string, to?: string) =>
    requestText(`/v1/audit/export?${new URLSearchParams(to ? { from, to } : { from }).toString()}`),
  requestRollback: (token: string) =>
    request<{ status: string }>(`/v1/writes/rollback/${encodeURIComponent(token)}`, { method: "POST" }),
  runCsv: (id: string) => requestText(`/v1/discovery/runs/${encodeURIComponent(id)}.csv`),
};
