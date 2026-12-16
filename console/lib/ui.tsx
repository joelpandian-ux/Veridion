import type { Decision } from "./api";

const DECISION_LABEL: Record<Decision, string> = {
  ALLOW_COMMIT: "Allowed",
  QUARANTINE_APPROVAL_REQUIRED: "Needs approval",
  HARD_BLOCK: "Blocked",
  ALLOW_WITH_REDACTION: "Allowed (redacted)",
};

const DECISION_TONE: Record<Decision, string> = {
  ALLOW_COMMIT: "ok",
  QUARANTINE_APPROVAL_REQUIRED: "warn",
  HARD_BLOCK: "bad",
  ALLOW_WITH_REDACTION: "ok",
};

export function DecisionBadge({ decision }: { decision: Decision }) {
  return <span className={`badge ${DECISION_TONE[decision]}`}>{DECISION_LABEL[decision]}</span>;
}

export function Badge({ tone, children }: { tone: "ok" | "warn" | "bad" | "muted"; children: React.ReactNode }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <div className="error">
      Can&apos;t reach the UECP API. {error}
    </div>
  );
}

export const usd = (n: number | null | undefined) =>
  n == null ? "—" : n.toLocaleString("en-US", { style: "currency", currency: "USD" });

export const when = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" }) : "—";
