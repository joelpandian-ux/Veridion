// Thin client for the UECP edge API.

import { getToken } from "./auth";

export const API_URL = process.env.NEXT_PUBLIC_UECP_API_URL ?? "http://localhost:8443";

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

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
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

export const api = {
  me: () => request<Me>("/v1/me"),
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
  verify: () => request<AuditVerify>("/v1/audit/verify"),
};
