"use client";

import { useState } from "react";
import { api, type Variance } from "@/lib/api";
import { ErrorNote, usd } from "@/lib/ui";

const EFFECT_LABEL: Record<string, string> = {
  volume_usd: "Volume (more or fewer units)",
  mix_usd: "Mix (which products sold)",
  price_usd: "Price (discounts and deals)",
  cost_usd: "Landed cost per unit",
  new_products_usd: "New products",
  dropped_products_usd: "Products no longer sold",
};

const day = (offset: number) => new Date(Date.now() + offset * 864e5).toISOString().slice(0, 10);

function Effects({ v }: { v: Variance }) {
  const max = Math.max(1, ...Object.values(v.effects).map((x) => Math.abs(x)));
  return (
    <div className="effects">
      {Object.entries(v.effects).map(([k, x]) => (
        <div className="effect" key={k}>
          <span>{EFFECT_LABEL[k] ?? k}</span>
          <div className={`bar ${x >= 0 ? "pos" : "neg"}`} style={{ width: `${(Math.abs(x) / max) * 100}%` }} />
          <span className="num">{usd(x)}</span>
        </div>
      ))}
    </div>
  );
}

function Ranked({ title, rows }: { title: string; rows: { key: string; price_effect_usd: number }[] }) {
  if (!rows.length) return null;
  return (
    <>
      <h3>{title}</h3>
      <table>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>
              <td>{r.key}</td>
              <td className="num">{usd(r.price_effect_usd)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export default function VariancePage() {
  const [q, setQ] = useState({ base_from: day(-60), base_to: day(-30), current_from: day(-30), current_to: day(1) });
  const [v, setV] = useState<Variance | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      setV(await api.variance(q));
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };
  const field = (k: keyof typeof q) => (
    <input type="date" value={q[k]} onChange={(e) => setQ({ ...q, [k]: e.target.value })} />
  );

  return (
    <>
      <h1>Margin variance</h1>
      <p className="sub">
        Why gross margin moved between two periods, split into volume, mix, price and cost effects that add up exactly
        to the change. The price effect is then traced to who quoted each line and what the firewall decided.
      </p>
      <form className="toolbar" onSubmit={run}>
        <span className="small">Before</span> {field("base_from")} {field("base_to")}
        <span className="small">After</span> {field("current_from")} {field("current_to")}
        <button className="primary" disabled={busy}>
          {busy ? "Working…" : "Explain"}
        </button>
      </form>
      <ErrorNote error={err} />
      {v ? (
        <section>
          <div className="cards">
            <div className="card">
              <div className="label">Margin before</div>
              <div className="value">{usd(v.base.margin_usd)}</div>
              <div className="small">{v.base.quotes} quotes</div>
            </div>
            <div className="card">
              <div className="label">Margin after</div>
              <div className="value">{usd(v.current.margin_usd)}</div>
              <div className="small">{v.current.quotes} quotes</div>
            </div>
            <div className="card">
              <div className="label">Change</div>
              <div className="value">{usd(v.change_usd)}</div>
            </div>
          </div>
          <Effects v={v} />
          <Ranked title="Price effect by cause" rows={v.price_effect_by_cause} />
          <Ranked title="Price effect by agent or salesperson" rows={v.price_effect_by_actor} />
          <Ranked title="AI agents versus people" rows={v.price_effect_by_actor_type} />
          {v.largest_price_effects.length ? (
            <>
              <h3>Lines that cost the most</h3>
              <table>
                <thead>
                  <tr>
                    <th>Quote</th>
                    <th>Product</th>
                    <th>Who</th>
                    <th>Why it went through</th>
                    <th className="num">Price effect</th>
                  </tr>
                </thead>
                <tbody>
                  {v.largest_price_effects.map((l, i) => (
                    <tr key={`${l.native_id}-${l.uecp_sku_id}-${i}`}>
                      <td className="mono">{l.native_id}</td>
                      <td className="mono">{l.uecp_sku_id}</td>
                      <td>{l.actor}</td>
                      <td className="small">{l.cause}</td>
                      <td className="num">{usd(l.price_effect_usd)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}
          <p className="small">
            {v.excluded_quotes.base + v.excluded_quotes.current} blocked or rejected quotes left out: {v.excluded_quotes.why}.
          </p>
        </section>
      ) : null}
    </>
  );
}
