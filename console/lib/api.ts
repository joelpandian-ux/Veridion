// Thin client for the UECP edge API.

export const API_URL = process.env.NEXT_PUBLIC_UECP_API_URL ?? "http://localhost:8443";
export const TENANT = process.env.NEXT_PUBLIC_UECP_TENANT ?? "tnt_global_mfg_retail_01";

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
  tools: Record<string, { max_level: string; l3_max_value_usd: string | null; l2_approvers: string[] }>;
  rego_ref: string;
}

export interface PolicyVersion {
  version: number;
  content_hash: string;
  published_by: string;
  published_at: string;
  note: string | null;
  active: boolean;
}

export interface AuditVerify {
  entries: number;
  intact: boolean;
  first_broken_seq: number | null;
  merkle_root: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", "X-Tenant-Id": TENANT, ...init?.headers },
    cache: "no-store",
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`${res.status} ${res.statusText}: ${text}`);
  }
  return (await res.json()) as T;
}

export const api = {
  evaluations: (limit = 100) => request<EvaluationSummary[]>(`/v1/evaluations?limit=${limit}`),
  approvals: (status?: ApprovalTicket["status"]) =>
    request<ApprovalTicket[]>(`/v1/approvals${status ? `?status=${status}` : ""}`),
  decide: (ticketId: string, approve: boolean, approver: string, reason: string) =>
    request<ApprovalTicket>(`/v1/approvals/${encodeURIComponent(ticketId)}/decision`, {
      method: "POST",
      body: JSON.stringify({ approve, approver, reason: reason || null }),
    }),
  policies: () => request<PolicySet>("/v1/policies"),
  policyVersions: () => request<PolicyVersion[]>("/v1/policies/versions"),
  activate: (version: number, by: string) =>
    request<PolicyVersion>(
      `/v1/policies/versions/${version}/activate?activated_by=${encodeURIComponent(by)}`,
      { method: "POST" },
    ),
  verify: () => request<AuditVerify>("/v1/audit/verify"),
};
