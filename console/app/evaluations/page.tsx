"use client";

import Link from "next/link";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { Badge, DecisionBadge, ErrorNote, usd, when } from "@/lib/ui";

const load = () => api.evaluations(200);

export default function Evaluations() {
  const { data, error } = usePoll(load);
  const rows = data ?? [];
  return (
    <>
      <h1>Evaluations</h1>
      <p className="sub">Every quote and agent tool call the firewall checked, newest first.</p>
      <ErrorNote error={error} />
      {rows.length === 0 ? (
        <div className="empty">Nothing evaluated yet.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>What</th>
              <th>Actor</th>
              <th className="num">Value</th>
              <th className="num">Margin</th>
              <th>Policies broken</th>
              <th>Autonomy</th>
              <th>Decision</th>
              <th className="num">ms</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.evaluation_id}>
                <td className="nowrap">{when(e.recorded_at)}</td>
                <td>
                  <Link href={`/lineage?id=${encodeURIComponent(e.evaluation_id)}`} title="Show lineage">
                    {e.title}
                  </Link>
                  {e.tool ? <div className="small mono">{e.tool}</div> : null}
                  {e.adjusted_arguments ? (
                    <div className="small">
                      Corrected to{" "}
                      {typeof e.adjusted_arguments.transfer_price_usd === "number"
                        ? usd(e.adjusted_arguments.transfer_price_usd)
                        : JSON.stringify(e.adjusted_arguments)}
                    </div>
                  ) : null}
                  {e.reason ? <div className="small">{e.reason}</div> : null}
                </td>
                <td className="mono">{e.actor}</td>
                <td className="num">{usd(e.value_usd)}</td>
                <td className="num">{e.margin_pct == null ? "—" : `${e.margin_pct.toFixed(2)}%`}</td>
                <td className="mono ids">
                  {e.violated_policies.length === 0 && e.adjusted_policies.length === 0 ? "—" : null}
                  {e.violated_policies.map((p) => (
                    <div key={p}>{p}</div>
                  ))}
                  {e.adjusted_policies.map((p) => (
                    <div key={p} title="Auto-corrected by the firewall">
                      {p} <span className="small">(adjusted)</span>
                    </div>
                  ))}
                </td>
                <td>
                  <Badge tone="muted">{e.autonomy_level}</Badge>
                </td>
                <td>
                  <DecisionBadge decision={e.decision} />
                  {e.policy_decision !== e.decision ? (
                    <div className="small">policy said {e.policy_decision.toLowerCase().replaceAll("_", " ")}</div>
                  ) : null}
                </td>
                <td className="num">{e.latency_ms ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
