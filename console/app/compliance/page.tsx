"use client";

import { useEffect, useState } from "react";
import { api, type ComplianceEvidence } from "@/lib/api";
import { Badge, ErrorNote, when } from "@/lib/ui";

const TONE = { pass: "ok", fail: "bad", manual: "muted" } as const;

export default function CompliancePage() {
  const [ev, setEv] = useState<ComplianceEvidence | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.complianceEvidence().then(setEv, (x) => setErr(String(x)));
  }, []);
  return (
    <>
      <h2>Compliance evidence</h2>
      <p className="small">
        Point-in-time evidence for the controls this platform can check itself, mapped to SOC 2 criteria and ISO
        27001:2022 Annex A. It supports an audit; it is not one. Controls marked manual are collected elsewhere.
      </p>
      <ErrorNote error={err} />
      {ev ? (
        <>
          <div className="cards">
            {(["pass", "fail", "manual"] as const).map((k) => (
              <div className="card" key={k}>
                <div className="label">{k}</div>
                <div className="value">{ev.summary[k]}</div>
              </div>
            ))}
            <div className="card">
              <div className="label">Generated</div>
              <div className="value small">{when(ev.generated_at)}</div>
              <div className="small">policy set v{ev.policy_set_version}</div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>Control</th>
                <th>Status</th>
                <th>SOC 2</th>
                <th>ISO 27001</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {ev.controls.map((c) => (
                <tr key={c.control_id}>
                  <td>
                    <div>{c.title}</div>
                    <div className="small">{c.control_id}</div>
                  </td>
                  <td>
                    <Badge tone={TONE[c.status]}>{c.status}</Badge>
                  </td>
                  <td>{c.soc2.join(", ")}</td>
                  <td>{c.iso27001_2022.join(", ")}</td>
                  <td className="small">{c.evidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
    </>
  );
}
