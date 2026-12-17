"use client";

import { useState } from "react";
import { api, type PromoSimulation, type SettlementRun } from "@/lib/api";
import { Badge, ErrorNote, usd } from "@/lib/ui";

const CAUSE: Record<string, string> = {
  fx_rounding: "FX rounding",
  fee_rate_shift: "Gateway fee rate changed",
  timing_cutoff: "Timing cutoff",
  chargeback: "Chargeback",
  refund_without_return: "Refund with no return scan",
  unexplained: "Unexplained",
};

function Promo() {
  const [f, setF] = useState({
    brand_code: "BRAND_B",
    channel: "MARKETPLACE_AMAZON",
    discount_pct: 35,
    skus: "SKU-BRB-RUN-001, SKU-BRB-RUN-002, SKU-BRB-SLD-010",
  });
  const [sim, setSim] = useState<PromoSimulation | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      setSim(
        await api.simulatePromo({
          brand_code: f.brand_code,
          channel: f.channel,
          discount_pct: f.discount_pct,
          sku_ids: f.skus.split(",").map((s) => s.trim()).filter(Boolean),
        }),
      );
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };
  return (
    <section>
      <h3>Promotion what-if</h3>
      <p className="small">
        The same check the firewall runs when a pricing agent or merchandiser publishes a promotion: net margin after
        landed cost, FX and channel commission, and Minimum Advertised Price agreements.
      </p>
      <form className="toolbar" onSubmit={run}>
        <input value={f.brand_code} onChange={(e) => setF({ ...f, brand_code: e.target.value })} aria-label="Brand" />
        <select value={f.channel} onChange={(e) => setF({ ...f, channel: e.target.value })} aria-label="Channel">
          <option>MARKETPLACE_AMAZON</option>
          <option>D2C_SHOPIFY</option>
          <option>POS_STORES</option>
        </select>
        <input
          type="number"
          min={1}
          max={99}
          value={f.discount_pct}
          onChange={(e) => setF({ ...f, discount_pct: Number(e.target.value) })}
          aria-label="Discount %"
        />
        <span className="small">% off</span>
        <input style={{ minWidth: 360 }} value={f.skus} onChange={(e) => setF({ ...f, skus: e.target.value })} aria-label="SKUs" />
        <button className="primary">Check</button>
      </form>
      <ErrorNote error={err} />
      {sim ? (
        <>
          <div className="cards">
            <div className="card">
              <div className="label">Lowest net margin</div>
              <div className="value">{sim.min_net_margin_pct}%</div>
              <div className="small">{sim.worst_sku}</div>
            </div>
            <div className="card">
              <div className="label">MAP undercuts</div>
              <div className="value">{sim.map_undercut_count}</div>
            </div>
            <div className="card">
              <div className="label">Deepest compliant discount</div>
              <div className="value">{sim.suggested_max_discount_pct ?? "—"}%</div>
              <div className="small">
                margin allows {sim.max_discount_for_margin_pct ?? "—"}%, MAP allows {sim.max_discount_for_map_pct ?? "—"}%
              </div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>SKU</th>
                <th className="num">List</th>
                <th className="num">Promo price</th>
                <th className="num">MAP</th>
                <th className="num">Landed cost</th>
                <th className="num">Net margin</th>
              </tr>
            </thead>
            <tbody>
              {sim.items.map((i) => (
                <tr key={i.uecp_sku_id}>
                  <td>{i.uecp_sku_id}</td>
                  <td className="num">
                    {i.list_price.toFixed(2)} {i.currency}
                  </td>
                  <td className="num">
                    {i.promo_price.toFixed(2)}{" "}
                    {i.map_price != null && i.promo_price < i.map_price ? <Badge tone="bad">below MAP</Badge> : null}
                  </td>
                  <td className="num">{i.map_price?.toFixed(2) ?? "—"}</td>
                  <td className="num">{usd(i.landed_cost_usd)}</td>
                  <td className="num">{i.net_margin_pct}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
    </section>
  );
}

function Settlement() {
  const [run, setRun] = useState<SettlementRun | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    setErr(null);
    try {
      setRun(await api.reconcileSample());
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <section>
      <h3>Settlement autopilot</h3>
      <p className="small">
        Matches Stripe payouts (charges, refunds, fees, disputes) to what the ledger booked and to warehouse return scans.
        Small variances with a known benign cause get a balanced clearing journal automatically; everything else goes to
        the controller as an approval.
      </p>
      <button className="primary" onClick={() => void go()} disabled={busy}>
        {busy ? "Reconciling…" : "Reconcile sample payouts"}
      </button>
      <ErrorNote error={err} />
      {run ? (
        <>
          <div className="cards">
            <div className="card">
              <div className="label">Payouts</div>
              <div className="value">{run.summary.payouts}</div>
              <div className="small">{run.summary.tied_out} tied out with no variance</div>
            </div>
            <div className="card">
              <div className="label">Cleared automatically</div>
              <div className="value">
                {run.summary.auto_cleared} of {run.summary.variances}
              </div>
              <div className="small">{usd(run.summary.auto_cleared_usd)}</div>
            </div>
            <div className="card">
              <div className="label">Sent to accounting</div>
              <div className="value">{run.summary.escalated}</div>
              <div className="small">{usd(run.summary.escalated_usd)}</div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>Payout</th>
                <th>Cause</th>
                <th className="num">Variance</th>
                <th>What happened</th>
                <th>Journal</th>
              </tr>
            </thead>
            <tbody>
              {run.variances.map((v) => (
                <tr key={`${v.payout_id}-${v.component}-${v.cause}-${v.detail}`}>
                  <td className="mono">{v.payout_id}</td>
                  <td>
                    {CAUSE[v.cause] ?? v.cause}
                    <div className="small">{v.detail}</div>
                  </td>
                  <td className="num">
                    {v.variance.toFixed(2)} {v.currency}
                  </td>
                  <td>
                    {v.resolution === "auto_cleared" ? (
                      <Badge tone="ok">Cleared (L3)</Badge>
                    ) : (
                      <>
                        <Badge tone="warn">Escalated</Badge>
                        <div className="small">{v.remediation_workflow?.routed_to.join(", ")}</div>
                      </>
                    )}
                  </td>
                  <td className="small">
                    {v.journal
                      ? v.journal.lines
                          .map((l) => `${l.debit ? "Dr" : "Cr"} ${l.account} ${(l.debit || l.credit).toFixed(2)}`)
                          .join(" / ")
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
    </section>
  );
}

export default function RetailPage() {
  return (
    <>
      <h1>Retail</h1>
      <p className="sub">Promotion margin protection and omnichannel settlement close.</p>
      <Promo />
      <Settlement />
    </>
  );
}
