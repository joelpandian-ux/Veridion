"use client";

import Link from "next/link";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { DecisionBadge, ErrorNote, usd, when } from "@/lib/ui";

const loadAll = () => Promise.all([api.evaluations(200), api.approvals("PENDING"), api.verify(), api.policies()]);

export default function Overview() {
  const { data, error } = usePoll(loadAll);
  const [evals, pending, verify, policies] = data ?? [[], [], null, null];

  const count = (d: string) => evals.filter((e) => e.decision === d).length;
  const leakage = evals
    .filter((e) => e.decision !== "ALLOW_COMMIT" && e.value_usd != null)
    .reduce((s, e) => s + (e.value_usd ?? 0), 0);

  return (
    <>
      <h1>Overview</h1>
      <p className="sub">What the firewall has caught across connected systems and AI agents.</p>
      <ErrorNote error={error} />

      <div className="cards">
        <div className="card">
          <div className="label">Evaluations (last 200)</div>
          <div className="value">{evals.length}</div>
        </div>
        <div className="card">
          <div className="label">Allowed</div>
          <div className="value">{count("ALLOW_COMMIT")}</div>
        </div>
        <div className="card">
          <div className="label">Held for approval</div>
          <div className="value">{count("QUARANTINE_APPROVAL_REQUIRED")}</div>
        </div>
        <div className="card">
          <div className="label">Blocked</div>
          <div className="value">{count("HARD_BLOCK")}</div>
        </div>
        <div className="card">
          <div className="label">Value stopped or held</div>
          <div className="value">{usd(leakage)}</div>
        </div>
        <div className="card">
          <div className="label">Waiting on a person</div>
          <div className="value">
            <Link href="/approvals">{pending.length}</Link>
          </div>
        </div>
        <div className="card">
          <div className="label">Audit chain</div>
          <div className="value">{verify ? (verify.intact ? "Intact" : "BROKEN") : "—"}</div>
          <div className="hint">
            {verify ? `${verify.entries} entries · root ${verify.merkle_root.slice(0, 14)}…` : ""}
          </div>
        </div>
        <div className="card">
          <div className="label">Active policy set</div>
          <div className="value">{policies ? `v${policies.version}` : "—"}</div>
          <div className="hint">{policies ? `${policies.policies.length} policies · fail-${policies.fail_mode}` : ""}</div>
        </div>
      </div>

      <h2>Latest</h2>
      {evals.length === 0 ? (
        <div className="empty">No evaluations yet. Run scripts/demo_agent.py to generate some.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>What</th>
              <th>Actor</th>
              <th>Decision</th>
            </tr>
          </thead>
          <tbody>
            {evals.slice(0, 8).map((e) => (
              <tr key={e.evaluation_id}>
                <td className="nowrap">{when(e.recorded_at)}</td>
                <td>{e.title}</td>
                <td className="mono">{e.actor}</td>
                <td>
                  <DecisionBadge decision={e.decision} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
