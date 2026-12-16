"use client";

import { useState } from "react";
import {
  api,
  type Category,
  type CsvSource,
  type DiscoveryRun,
  type GroupRow,
  type PreviewMapping,
  type SuggestResult,
} from "@/lib/api";
import { useCan } from "@/lib/session";
import { usePoll } from "@/lib/usePoll";
import { Badge, DecisionBadge, ErrorNote, usd, when } from "@/lib/ui";

const loadRuns = () => api.runs();

const CATEGORIES: { key: Category; label: string; help: string }[] = [
  {
    key: "margin_leakage_usd",
    label: "Margin given away below floor",
    help: "Margin dollars the quotes fell short of their margin floor by.",
  },
  {
    key: "credit_overexposure_usd",
    label: "Receivables above credit line",
    help: "How far the quotes pushed customers past their approved credit.",
  },
  {
    key: "discount_overage_usd",
    label: "Discount above the cap",
    help: "List-price dollars discounted beyond the maximum. Overlaps margin leakage.",
  },
];

function pct(conf: number) {
  return `${Math.round(conf * 100)}%`;
}

function GroupTable({ title, rows }: { title: string; rows: GroupRow[] }) {
  if (!rows.length) return null;
  return (
    <>
      <h3>{title}</h3>
      <table>
        <thead>
          <tr>
            <th />
            <th>Quotes flagged</th>
            {CATEGORIES.map((c) => (
              <th key={c.key}>{c.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>
              <td className="mono">{r.key}</td>
              <td>{r.quotes}</td>
              {CATEGORIES.map((c) => (
                <td key={c.key}>{usd(r[c.key])}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function ReportView({ run }: { run: DiscoveryRun }) {
  const r = run.report;
  const t = r.totals;
  const [err, setErr] = useState<string | null>(null);

  const download = async () => {
    try {
      const text = await api.runCsv(run.run_id);
      const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `${run.run_id}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };

  return (
    <section>
      <h2>Leakage and Exposure Report</h2>
      <p className="small">
        {run.source.kind === "csv" ? run.source.filename : run.source.instance} · {r.records_read} source rows ·
        replayed against policy set v{r.policy_set_version} in effect on {r.as_of} · run by {run.created_by} on{" "}
        {when(run.created_at)}
      </p>
      <div className="cards">
        <div className="card">
          <div className="label">Quotes flagged</div>
          <div className="value">
            {t.quotes_flagged} / {t.quotes_evaluated}
          </div>
          <div className="small">{usd(t.revenue_flagged_usd)} of revenue</div>
        </div>
        {CATEGORIES.map((c) => (
          <div className="card" key={c.key} title={c.help}>
            <div className="label">{c.label}</div>
            <div className="value">{usd(t[c.key])}</div>
          </div>
        ))}
      </div>
      <p className="small">
        Would have been:{" "}
        {Object.entries(t.would_have_been).map(([d, n]) => (
          <span key={d}>
            {d === "ENGINE_ERROR" ? <Badge tone="bad">engine error</Badge> : <DecisionBadge decision={d as never} />}{" "}
            {n}{" "}
          </span>
        ))}
      </p>
      <p className="small">{r.note}</p>
      <div className="toolbar">
        <button onClick={() => void download()}>Download findings (CSV)</button>
      </div>
      <ErrorNote error={err} />

      <h3>By policy</h3>
      <table>
        <thead>
          <tr>
            <th>Policy</th>
            <th>Quotes</th>
            <th>Dollar impact</th>
          </tr>
        </thead>
        <tbody>
          {r.by_policy.map((p) => (
            <tr key={p.key}>
              <td>
                {p.label}
                <div className="small mono">{p.key}</div>
              </td>
              <td>{p.quotes}</td>
              <td>
                {usd(p.impact_usd)}
                <div className="small">{CATEGORIES.find((c) => c.key === p.category)?.label}</div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <GroupTable title="AI agents versus people" rows={r.by_actor_type} />
      <GroupTable title="By agent or salesperson" rows={r.by_actor} />
      <GroupTable title="By brand" rows={r.by_brand} />
      <GroupTable title="By channel" rows={r.by_channel} />

      <h3>Largest exposures</h3>
      <table>
        <thead>
          <tr>
            <th>Quote</th>
            <th>Who</th>
            <th>Revenue</th>
            <th>Margin</th>
            <th>Would have been</th>
            <th>Why</th>
          </tr>
        </thead>
        <tbody>
          {r.top_offenders.map((o) => (
            <tr key={o.native_id}>
              <td className="mono">
                {o.native_id}
                <div className="small">
                  {o.brand_code} / {o.channel}
                </div>
              </td>
              <td>
                {o.actor}
                <div className="small">{o.actor_type === "AI_AGENT" ? "AI agent" : "person"}</div>
              </td>
              <td>{usd(o.gross_revenue_usd)}</td>
              <td>{o.gross_margin_pct}%</td>
              <td>
                <DecisionBadge decision={o.would_have_been} />
              </td>
              <td>
                {o.violations.map((v) => (
                  <div key={v.policy_id} className="small">
                    {v.message} ({usd(v.impact_usd)})
                  </div>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {r.mapping_error_count ? (
        <details>
          <summary>{r.mapping_error_count} source records could not be mapped</summary>
          <ul>
            {r.mapping_errors.map((e) => (
              <li key={e.record} className="small">
                <span className="mono">{e.record}</span>: {e.errors.join("; ")}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      <details>
        <summary>Mapping spec used</summary>
        <pre className="doc">{run.spec_yaml}</pre>
      </details>
    </section>
  );
}

export default function Discovery() {
  const { data, error, reload } = usePoll(loadRuns, 30000);
  const canWrite = useCan("policy_write");
  const [source, setSource] = useState<CsvSource | null>(null);
  const [suggest, setSuggest] = useState<SuggestResult | null>(null);
  const [spec, setSpec] = useState("");
  const [lookups, setLookups] = useState("");
  const [useClaude, setUseClaude] = useState(false);
  const [preview, setPreview] = useState<PreviewMapping | null>(null);
  const [selected, setSelected] = useState<DiscoveryRun | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const act = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    setErr(null);
    try {
      await fn();
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(null);
    }
  };

  const input = () => {
    if (!source) throw new Error("Choose a CSV export first");
    let parsed: Record<string, Record<string, unknown>> | undefined;
    if (lookups.trim()) {
      try {
        parsed = JSON.parse(lookups);
      } catch {
        throw new Error('Lookup tables must be JSON, like {"STANDARD_COST_USD": {"VALVE-404": "268.50"}}');
      }
    }
    return { source, spec_yaml: spec, lookups: parsed };
  };

  const onFile = async (f: File | null) => {
    setSuggest(null);
    setPreview(null);
    setSource(f ? { kind: "csv", filename: f.name, text: await f.text() } : null);
  };

  return (
    <>
      <h1>Discovery</h1>
      <p className="sub">
        Shadow mode: read past quotes from a source system without changing anything, map them to the canonical
        quote, and see what today&apos;s policies would have caught, in dollars. Live Salesforce and Odoo pulls use the
        same API; this page takes a CSV export.
      </p>
      <ErrorNote error={error ?? err} />

      {canWrite ? (
        <section className="discovery">
          <h2>New run</h2>
          <div className="toolbar">
            <input type="file" accept=".csv" onChange={(e) => void onFile(e.target.files?.[0] ?? null)} />
            <label className="small">
              <input type="checkbox" checked={useClaude} onChange={(e) => setUseClaude(e.target.checked)} /> also ask
              Claude
            </label>
            <button
              disabled={!source || !!busy}
              onClick={() =>
                void act("suggest", async () => {
                  const s = await api.suggestMapping(source as CsvSource, useClaude);
                  setSuggest(s);
                  if (!spec.trim()) setSpec(s.draft_spec_yaml);
                })
              }
            >
              {busy === "suggest" ? "Reading…" : "Suggest mapping"}
            </button>
          </div>

          {suggest ? (
            <>
              {suggest.note ? <div className="issue warn">{suggest.note}</div> : null}
              <table>
                <thead>
                  <tr>
                    <th>Canonical field</th>
                    <th>Source field</th>
                    <th>Confidence</th>
                    <th>Why</th>
                  </tr>
                </thead>
                <tbody>
                  {suggest.suggestions.map((s) => (
                    <tr key={s.target}>
                      <td className="mono">{s.target}</td>
                      <td className="mono">{s.source ?? (s.lookup_table ? `lookup ${s.lookup_table}` : "—")}</td>
                      <td>
                        <Badge tone={s.confidence >= 0.8 ? "ok" : s.confidence >= 0.6 ? "warn" : "muted"}>
                          {pct(s.confidence)}
                        </Badge>
                      </td>
                      <td className="small">{s.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}

          <label className="small">Mapping spec (YAML). Review the suggestions and edit before running.</label>
          <textarea rows={12} className="mono" value={spec} onChange={(e) => setSpec(e.target.value)} />
          <label className="small">
            Lookup tables from the ERP (optional JSON; tables in the server&apos;s lookup folder are used too)
          </label>
          <textarea rows={3} className="mono" value={lookups} onChange={(e) => setLookups(e.target.value)} />
          <div className="toolbar">
            <button
              disabled={!source || !spec.trim() || !!busy}
              onClick={() => void act("preview", async () => setPreview(await api.previewMapping(input())))}
            >
              {busy === "preview" ? "Mapping…" : "Preview first 20 rows"}
            </button>
            <button
              className="primary"
              disabled={!source || !spec.trim() || !!busy}
              onClick={() =>
                void act("run", async () => {
                  setSelected(await api.startRun(input()));
                  await reload();
                })
              }
            >
              {busy === "run" ? "Replaying…" : "Run discovery"}
            </button>
          </div>
          {preview ? (
            <div className={preview.errors.length ? "issue warn" : "okbox"}>
              {preview.objects.length} quotes mapped from {preview.rows} rows
              {preview.errors.length ? `; ${preview.errors.length} could not be mapped:` : "."}
              {preview.errors.slice(0, 5).map((e) => (
                <div key={e.record} className="small">
                  {e.record}: {e.errors.join("; ")}
                </div>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      <h2>Past runs</h2>
      <table>
        <thead>
          <tr>
            <th>Run</th>
            <th>Source</th>
            <th>Flagged</th>
            <th>Margin given away</th>
            <th>Above credit line</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(data ?? []).map((r) => (
            <tr key={r.run_id} className={selected?.run_id === r.run_id ? "selected" : ""}>
              <td className="nowrap">
                {when(r.created_at)}
                <div className="small">{r.created_by}</div>
              </td>
              <td>{r.source.filename ?? r.source.instance}</td>
              <td>
                {r.totals.quotes_flagged} / {r.totals.quotes_evaluated}
              </td>
              <td>{usd(r.totals.margin_leakage_usd)}</td>
              <td>{usd(r.totals.credit_overexposure_usd)}</td>
              <td>
                <button onClick={() => void act("open", async () => setSelected(await api.run(r.run_id)))}>
                  Open
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {selected ? <ReportView run={selected} /> : null}
    </>
  );
}
