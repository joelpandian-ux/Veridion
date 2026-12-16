"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { useCan } from "@/lib/session";
import { usePoll } from "@/lib/usePoll";
import { PolicyEditor } from "./editor";
import { Badge, ErrorNote, when } from "@/lib/ui";

const load = () => Promise.all([api.policies(), api.policyVersions()]);

const SEVERITY_TONE: Record<string, "ok" | "warn" | "bad" | "muted"> = {
  ALERT_ONLY: "muted",
  AUTO_ADJUST: "ok",
  BLOCK_WITH_OVERRIDE: "warn",
  HARD_BLOCK: "bad",
};

export default function Policies() {
  const { data, error, reload } = usePoll(load, 10000);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(false);
  const canWrite = useCan("policy_write");
  const [set, versions] = data ?? [null, []];

  const activate = async (v: number) => {
    setBusy(true);
    try {
      await api.activate(v);
      await reload();
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h1>Policies</h1>
      <p className="sub">
        The rules the firewall enforces.{" "}
        {set ? (
          <>
            Active version <b>v{set.version}</b>, rule bundle <code>{set.rego_ref.slice(0, 19)}…</code>
          </>
        ) : null}
      </p>
      <ErrorNote error={error} />

      {set?.conflicts.map((c, i) => (
        <div key={i} className="warnbox">
          {c.message}
        </div>
      ))}

      {set && canWrite && !editing ? (
        <div className="toolbar">
          <button className="primary" onClick={() => setEditing(true)}>
            Edit policies
          </button>
        </div>
      ) : null}

      {set && editing ? (
        <PolicyEditor
          set={set}
          onDone={() => {
            setEditing(false);
            void reload();
          }}
        />
      ) : null}

      {set && !editing ? (
        <table>
          <thead>
            <tr>
              <th>Policy</th>
              <th>Applies to</th>
              <th>Rule</th>
              <th>Severity</th>
              <th>Approvers</th>
            </tr>
          </thead>
          <tbody>
            {set.policies.map((p) => (
              <tr key={p.policy_id}>
                <td>
                  <div className="mono">{p.policy_id}</div>
                  <div>{p.rule_name}</div>
                  <div className="small">{p.explanation}</div>
                </td>
                <td className="small">
                  {p.object}
                  {Object.entries(p.scope).map(([k, v]) => (
                    <div key={k}>
                      {k} = <code>{v}</code>
                    </div>
                  ))}
                </td>
                <td className="mono">
                  {p.type}
                  {Object.entries(p.params).map(([k, v]) => (
                    <div key={k}>
                      {k}: {v}
                    </div>
                  ))}
                </td>
                <td>
                  <Badge tone={SEVERITY_TONE[p.severity] ?? "muted"}>{p.severity}</Badge>
                </td>
                <td className="small">{p.approvers.join(", ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}

      {set ? (
        <>
          <h2>AI agent tools</h2>
          <table>
            <thead>
              <tr>
                <th>Tool</th>
                <th>Highest autonomy</th>
                <th>L3 value limit</th>
                <th>Draft approvers</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(set.tools).map(([name, t]) => (
                <tr key={name}>
                  <td className="mono">{name}</td>
                  <td>
                    <Badge tone="muted">{t.max_level}</Badge>
                  </td>
                  <td>{t.l3_max_value_usd ? `$${Number(t.l3_max_value_usd).toLocaleString()}` : "none"}</td>
                  <td className="small">{t.l2_approvers.join(", ") || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}

      <h2>Version history</h2>
      <table>
        <thead>
          <tr>
            <th>Version</th>
            <th>Published</th>
            <th>By</th>
            <th>Note</th>
            <th>Hash</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {versions.map((v) => (
            <tr key={v.version}>
              <td>
                v{v.version} {v.active ? <Badge tone="ok">active</Badge> : null}
              </td>
              <td>{when(v.published_at)}</td>
              <td className="mono">{v.published_by}</td>
              <td>{v.note ?? "—"}</td>
              <td className="mono">{v.content_hash.slice(0, 12)}</td>
              <td>
                {v.active || !canWrite ? null : (
                  <button disabled={busy} onClick={() => activate(v.version)}>
                    Make active
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
