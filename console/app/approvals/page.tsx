"use client";

import { useState } from "react";
import { api, type ApprovalTicket } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { Badge, ErrorNote, when } from "@/lib/ui";

const load = () => api.approvals();

function Pending({ t, approver, onDone }: { t: ApprovalTicket; approver: string; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const decide = async (approve: boolean) => {
    setBusy(true);
    setErr(null);
    try {
      await api.decide(t.approval_ticket_id, approve, approver, reason);
      onDone();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <tr>
      <td className="mono">{t.approval_ticket_id}</td>
      <td className="nowrap">{when(t.created_at)}</td>
      <td className="mono ids">
        {t.policy_ids.length ? t.policy_ids.map((p) => <div key={p}>{p}</div>) : "Draft (L2)"}
      </td>
      <td className="small">{t.routed_to.join(", ")}</td>
      <td>
        <div className="row">
          <input placeholder="Reason (optional)" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button className="primary" disabled={busy || !approver} onClick={() => decide(true)}>
            Approve
          </button>
          <button className="danger" disabled={busy || !approver} onClick={() => decide(false)}>
            Reject
          </button>
        </div>
        {err ? <div className="small">{err}</div> : null}
      </td>
    </tr>
  );
}

export default function Approvals() {
  const { data, error, reload } = usePoll(load);
  const [approver, setApprover] = useState("");
  const tickets = data ?? [];
  const pending = tickets.filter((t) => t.status === "PENDING");
  const decided = tickets.filter((t) => t.status !== "PENDING");

  return (
    <>
      <h1>Approvals</h1>
      <p className="sub">Transactions the firewall held until a person decides.</p>
      <ErrorNote error={error} />
      <div className="row" style={{ marginBottom: 12 }}>
        <label htmlFor="approver">Deciding as</label>
        <input
          id="approver"
          placeholder="you@company.com"
          value={approver}
          onChange={(e) => setApprover(e.target.value)}
        />
        <span className="small">Single sign-on replaces this field in a later release.</span>
      </div>

      <h2>Waiting ({pending.length})</h2>
      {pending.length === 0 ? (
        <div className="empty">Nothing is waiting for approval.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Ticket</th>
              <th>Opened</th>
              <th>Policies</th>
              <th>Routed to</th>
              <th>Decision</th>
            </tr>
          </thead>
          <tbody>
            {pending.map((t) => (
              <Pending key={t.approval_ticket_id} t={t} approver={approver} onDone={reload} />
            ))}
          </tbody>
        </table>
      )}

      <h2>Decided</h2>
      {decided.length === 0 ? (
        <div className="empty">No decisions yet.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Ticket</th>
              <th>Outcome</th>
              <th>By</th>
              <th>When</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            {decided.map((t) => (
              <tr key={t.approval_ticket_id}>
                <td className="mono">{t.approval_ticket_id}</td>
                <td>
                  <Badge tone={t.status === "APPROVED" ? "ok" : "bad"}>{t.status.toLowerCase()}</Badge>
                </td>
                <td className="mono">{t.decided_by}</td>
                <td>{when(t.decided_at)}</td>
                <td>{t.reason ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
