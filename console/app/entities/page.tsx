"use client";

import { useCallback, useEffect, useState } from "react";
import { api, type EntityRecordIn, type Resolution } from "@/lib/api";
import { useCan } from "@/lib/session";
import { Badge, ErrorNote, when } from "@/lib/ui";

type Kind = "party" | "sku";
const KEY_COLUMNS = ["tax_id", "duns", "lei", "gtin", "mpn"];

// Minimal CSV parser (quoted fields, commas, newlines in quotes).
function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else cell += ch;
  }
  if (cell || row.length) rows.push([...row, cell]);
  const [head, ...body] = rows.filter((r) => r.some((c) => c.trim()));
  return body.map((r) => Object.fromEntries(head.map((h, i) => [h.trim(), (r[i] ?? "").trim()])));
}

function toRecords(rows: Record<string, string>[]): EntityRecordIn[] {
  return rows.map((r) => ({
    vendor: r.vendor,
    instance: r.instance || "default",
    native_id: r.native_id,
    name: r.name,
    country: r.country || undefined,
    keys: Object.fromEntries(KEY_COLUMNS.filter((k) => r[k]).map((k) => [k, r[k]])),
  }));
}

export default function Entities() {
  const canWrite = useCan("policy_write");
  const [kind, setKind] = useState<Kind>("party");
  const [res, setRes] = useState<Resolution | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setErr(null);
    try {
      setRes(await api.entities(kind));
    } catch (x) {
      setRes(null);
      const m = x instanceof Error ? x.message : String(x);
      if (!m.startsWith("404")) setErr(m);
    }
  }, [kind]);
  useEffect(() => {
    void load();
  }, [load]);

  const act = async (fn: () => Promise<Resolution>) => {
    setBusy(true);
    setErr(null);
    try {
      setRes(await fn());
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };

  const s = res?.result.summary;
  return (
    <>
      <h1>Entities</h1>
      <p className="sub">
        One customer or product, many system ids. Records sharing a tax id, DUNS or GTIN are joined outright; different
        tax ids never are. Close names go to review below. Tax ids are tokenized on arrival and never stored.
      </p>
      <div className="toolbar">
        <select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
          <option value="party">Customers and suppliers</option>
          <option value="sku">Products</option>
        </select>
        {canWrite ? (
          <>
            <input
              type="file"
              accept=".csv"
              disabled={busy}
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (f) {
                  const records = toRecords(parseCsv(await f.text()));
                  await act(() => api.resolveEntities(kind, records, false));
                }
              }}
            />
            <span className="small">CSV columns: vendor, instance, native_id, name, country, {KEY_COLUMNS.join(", ")}</span>
          </>
        ) : null}
      </div>
      <ErrorNote error={err} />
      {s ? (
        <>
          <div className="cards">
            <div className="card"><div className="label">Source records</div><div className="value">{s.source_records}</div></div>
            <div className="card"><div className="label">Golden records</div><div className="value">{s.golden_records}</div></div>
            <div className="card"><div className="label">Merged across systems</div><div className="value">{s.merged}</div></div>
            <div className="card"><div className="label">Need review</div><div className="value">{s.needs_review}</div></div>
          </div>
          <p className="small">Last run by {res?.created_by} on {when(res?.created_at)}</p>
          {res!.result.review.length ? (
            <>
              <h2>Possible matches to review</h2>
              <table>
                <thead><tr><th>Record</th><th>Record</th><th>Score</th><th>Why</th><th /></tr></thead>
                <tbody>
                  {res!.result.review.map((r) => (
                    <tr key={r.a + r.b}>
                      <td className="mono">{r.a}</td>
                      <td className="mono">{r.b}</td>
                      <td>{Math.round(r.score * 100)}%</td>
                      <td className="small">{r.reasons.join("; ")}</td>
                      <td className="nowrap">
                        {canWrite ? (
                          <>
                            <button disabled={busy} onClick={() => void act(() => api.reviewMatch(kind, r.a, r.b, true))}>Same</button>{" "}
                            <button disabled={busy} onClick={() => void act(() => api.reviewMatch(kind, r.a, r.b, false))}>Different</button>
                          </>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}
          <h2>Golden records</h2>
          <table>
            <thead><tr><th>Golden id</th><th>Name</th><th>Known as</th><th>Matched by</th></tr></thead>
            <tbody>
              {res!.result.golden.map((g) => (
                <tr key={g.uecp_id}>
                  <td className="mono">{g.uecp_id}</td>
                  <td>{g.name}</td>
                  <td>
                    {g.source_refs.map((m) => (
                      <div key={`${m.vendor}/${m.instance}/${m.native_id}`} className="small">
                        <Badge tone="muted">{m.vendor}</Badge> <span className="mono">{m.native_id}</span> {m.name}
                      </div>
                    ))}
                  </td>
                  <td className="small">{g.evidence.map((e) => e.reasons.join(", ")).join("; ") || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : (
        <div className="empty">No {kind === "party" ? "customers or suppliers" : "products"} resolved yet.</div>
      )}
    </>
  );
}
