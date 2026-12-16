"use client";

import { useState } from "react";
import { api, type Policy, type PolicySet, type PreviewResult } from "@/lib/api";
import { DecisionBadge } from "@/lib/ui";

const TEMPLATES: Record<string, { object: string; params: Record<string, number> }> = {
  margin_floor: { object: "CommercialQuote", params: { min_margin_pct: 20 } },
  credit_ceiling: { object: "CommercialQuote", params: { max_utilization_pct: 100 } },
  max_discount: { object: "CommercialQuote", params: { max_discount_pct: 30 } },
  transfer_price_markup: { object: "StockTransfer", params: { min_markup_pct: 5 } },
  safety_stock_floor: { object: "StockTransfer", params: {} },
};
const SEVERITIES = ["ALERT_ONLY", "AUTO_ADJUST", "BLOCK_WITH_OVERRIDE", "HARD_BLOCK"];

const scopeToText = (s: Record<string, string>) =>
  Object.entries(s)
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");

function textToScope(t: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of t.split(",")) {
    const [k, ...rest] = part.split("=");
    if (k?.trim() && rest.length) out[k.trim()] = rest.join("=").trim();
  }
  return out;
}

type Row = Policy & { _new?: boolean; _scopeText: string; _approversText: string };

const toRows = (ps: Policy[]): Row[] =>
  ps.map((p) => ({ ...p, _scopeText: scopeToText(p.scope), _approversText: p.approvers.join(", ") }));

function toDraft(set: PolicySet, rows: Row[]) {
  return {
    fail_mode: set.fail_mode,
    price_increment: set.price_increment,
    tools: set.tools,
    policies: rows.map(({ _new, _scopeText, _approversText, ...p }) => ({
      ...p,
      scope: textToScope(_scopeText),
      approvers: _approversText
        .split(",")
        .map((a) => a.trim())
        .filter(Boolean),
    })),
  };
}

export function PolicyEditor({ set, onDone }: { set: PolicySet; onDone: () => void }) {
  const [rows, setRows] = useState<Row[]>(() => toRows(set.policies));
  const [preview, setPreview] = useState<PreviewResult | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [newType, setNewType] = useState("margin_floor");

  const edit = (i: number, patch: Partial<Row>) => {
    setRows(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
    setPreview(null); // any edit invalidates the preview
  };

  const add = () => {
    const t = TEMPLATES[newType];
    setRows([
      ...rows,
      {
        policy_id: `POL-NEW-${rows.length + 1}`,
        type: newType,
        object: t.object,
        rule_name: "",
        severity: "BLOCK_WITH_OVERRIDE",
        scope: {},
        params: { ...t.params },
        approvers: [],
        explanation: "",
        _new: true,
        _scopeText: "",
        _approversText: "",
      },
    ]);
    setPreview(null);
  };

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {err ? <div className="error">{err}</div> : null}
      <table className="editor">
        <thead>
          <tr>
            <th>Policy</th>
            <th>Scope</th>
            <th>Threshold</th>
            <th>Severity</th>
            <th>Approvers</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td>
                {r._new ? (
                  <input value={r.policy_id} onChange={(e) => edit(i, { policy_id: e.target.value })} />
                ) : (
                  <div className="mono">{r.policy_id}</div>
                )}
                <input
                  style={{ width: "100%", marginTop: 4 }}
                  placeholder="Rule name"
                  value={r.rule_name}
                  onChange={(e) => edit(i, { rule_name: e.target.value })}
                />
                <input
                  style={{ width: "100%", marginTop: 4 }}
                  placeholder="Plain-English explanation"
                  value={r.explanation}
                  onChange={(e) => edit(i, { explanation: e.target.value })}
                />
                <div className="small mono">
                  {r.object} · {r.type}
                </div>
              </td>
              <td>
                <input
                  placeholder="everywhere"
                  title="key=value pairs, comma separated, e.g. brand_code=APEX_PRO, channel=B2B_DIRECT"
                  value={r._scopeText}
                  onChange={(e) => edit(i, { _scopeText: e.target.value })}
                />
              </td>
              <td>
                {Object.entries(r.params).map(([k, v]) => (
                  <label key={k} className="small" style={{ display: "block" }}>
                    {k}{" "}
                    <input
                      className="num"
                      type="number"
                      step="0.01"
                      value={v}
                      onChange={(e) => edit(i, { params: { ...r.params, [k]: Number(e.target.value) } })}
                    />
                  </label>
                ))}
                {Object.keys(r.params).length === 0 ? <span className="small">from inventory data</span> : null}
              </td>
              <td>
                <select value={r.severity} onChange={(e) => edit(i, { severity: e.target.value })}>
                  {SEVERITIES.map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </td>
              <td>
                <input
                  placeholder="email or slack://C123"
                  value={r._approversText}
                  onChange={(e) => edit(i, { _approversText: e.target.value })}
                />
              </td>
              <td>
                <button onClick={() => (setRows(rows.filter((_, j) => j !== i)), setPreview(null))}>Remove</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <div className="toolbar">
        <select value={newType} onChange={(e) => setNewType(e.target.value)}>
          {Object.keys(TEMPLATES).map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
        <button onClick={add}>Add policy</button>
        <span style={{ flex: 1 }} />
        <button onClick={onDone}>Cancel</button>
        <button
          disabled={busy}
          onClick={() => void run(async () => setPreview(await api.preview(toDraft(set, rows))))}
        >
          Preview impact
        </button>
      </div>

      {preview ? (
        <>
          {preview.conflicts.map((c, i) => (
            <div key={i} className="warnbox">
              {c.message}
            </div>
          ))}
          <div className={preview.changed ? "warnbox" : "okbox"}>
            Replayed the last {preview.replayed} decisions against this draft: {preview.changed} would
            change.
          </div>
          {preview.changed ? (
            <table>
              <thead>
                <tr>
                  <th>Evaluation</th>
                  <th>Before</th>
                  <th>After</th>
                  <th>Policies broken after</th>
                </tr>
              </thead>
              <tbody>
                {preview.changes.slice(0, 50).map((c) => (
                  <tr key={c.evaluation_id}>
                    <td className="mono">{c.evaluation_id.slice(0, 22)}…</td>
                    <td>
                      <DecisionBadge decision={c.before} />
                    </td>
                    <td>
                      <DecisionBadge decision={c.after} />
                    </td>
                    <td className="mono">{c.violations_after.join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
          <div className="toolbar">
            <input
              style={{ flex: 1 }}
              placeholder="What changed and why (saved with the version)"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <button
              className="primary"
              disabled={busy || !note}
              onClick={() =>
                void run(async () => {
                  await api.publish(toDraft(set, rows), note);
                  onDone();
                })
              }
            >
              Publish as v{set.version + 1}
            </button>
          </div>
        </>
      ) : (
        <p className="small">Preview the impact before publishing.</p>
      )}
    </>
  );
}
