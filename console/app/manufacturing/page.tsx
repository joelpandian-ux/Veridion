"use client";

import { useEffect, useState } from "react";
import { api, type EcoSimulation, type RebalanceProposal, type RebateReport } from "@/lib/api";
import { Badge, ErrorNote, usd } from "@/lib/ui";

const ACTION: Record<string, string> = {
  cut_over: "Cut over now",
  cut_over_and_quarantine_old_stock: "Cut over now, quarantine old stock",
  hold_until_stock_consumed: "Hold until stock is used",
  move_to_service_spares: "Move stock to service spares",
};

const today = () => new Date().toISOString().slice(0, 10);

function Eco() {
  const [f, setF] = useState({
    eco_number: "ECO-2026-0412",
    parent_sku_id: "sku_pump_assy_900",
    old_component: "sku_fastener_m12_a",
    new_component: "sku_fastener_m12_b",
    plants: "PL_DE_01, PL_IN_04, PL_US_02",
  });
  const [sim, setSim] = useState<EcoSimulation | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      setSim(
        await api.simulateEco({
          ...f,
          effective_date: today(),
          plants: f.plants.split(",").map((s) => s.trim()).filter(Boolean),
        }),
      );
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };
  return (
    <section>
      <h3>Engineering change pre-flight</h3>
      <p className="small">
        What the firewall checks when PLM releases an ECO: stock of the old component and open POs at every plant,
        and a cutover date per plant so stock is used before it is replaced.
      </p>
      <form className="toolbar" onSubmit={run}>
        <input value={f.eco_number} onChange={(e) => setF({ ...f, eco_number: e.target.value })} aria-label="ECO" />
        <input value={f.parent_sku_id} onChange={(e) => setF({ ...f, parent_sku_id: e.target.value })} aria-label="Parent" />
        <input value={f.old_component} onChange={(e) => setF({ ...f, old_component: e.target.value })} aria-label="Old component" />
        <input value={f.new_component} onChange={(e) => setF({ ...f, new_component: e.target.value })} aria-label="New component" />
        <input style={{ minWidth: 260 }} value={f.plants} onChange={(e) => setF({ ...f, plants: e.target.value })} aria-label="Plants" />
        <button className="primary">Check</button>
      </form>
      <ErrorNote error={err} />
      {sim ? (
        <>
          <div className="cards">
            <div className="card">
              <div className="label">Old stock at risk</div>
              <div className="value">{usd(sim.total_stock_value_usd)}</div>
              <div className="small">BOM revision {sim.bom_revision ?? "—"}</div>
            </div>
            <div className="card">
              <div className="label">Open POs to cancel</div>
              <div className="value">{sim.open_po_count}</div>
            </div>
            <div className="card">
              <div className="label">Component</div>
              <div className="value">
                {sim.safety_critical ? <Badge tone="bad">safety-critical</Badge> : <Badge tone="muted">standard</Badge>}
              </div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>Plant</th>
                <th className="num">On hand</th>
                <th className="num">Value</th>
                <th className="num">Days of stock</th>
                <th>Open POs</th>
                <th>Proposed</th>
                <th>Effective</th>
              </tr>
            </thead>
            <tbody>
              {sim.plants.map((p) => (
                <tr key={p.plant}>
                  <td>{p.plant}</td>
                  <td className="num">{p.old_component_on_hand}</td>
                  <td className="num">{usd(p.stock_value_usd)}</td>
                  <td className="num">{p.days_of_stock ?? "—"}</td>
                  <td>{p.open_pos.join(", ") || "—"}</td>
                  <td>{ACTION[p.proposed_action] ?? p.proposed_action}</td>
                  <td>{p.proposed_effective_date}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
    </section>
  );
}

function Rebates() {
  const [r, setR] = useState<RebateReport | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.rebatesSample().then(setR, (x) => setErr(String(x)));
  }, []);
  return (
    <section>
      <h3>Missed supplier volume rebates</h3>
      <p className="small">
        Vendor records from every subsidiary resolved to one global supplier (shared DUNS or tax id). Sample data.
      </p>
      <ErrorNote error={err} />
      {r ? (
        <>
          <div className="cards">
            <div className="card">
              <div className="label">Rebate left on the table</div>
              <div className="value">{usd(r.total_missed_rebate_usd)}</div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>Supplier</th>
                <th>Subsidiaries</th>
                <th className="num">Combined spend</th>
                <th className="num">Earned separately</th>
                <th className="num">If consolidated</th>
                <th className="num">Missed</th>
              </tr>
            </thead>
            <tbody>
              {r.suppliers.map((s) => (
                <tr key={s.uecp_party_id}>
                  <td>{s.supplier}</td>
                  <td>{s.subsidiaries.join(", ")}</td>
                  <td className="num">{usd(s.combined_spend_usd)}</td>
                  <td className="num">{usd(s.rebate_earned_separately_usd)}</td>
                  <td className="num">
                    {usd(s.rebate_if_consolidated_usd)} <span className="small">({s.consolidated_tier_pct}%)</span>
                  </td>
                  <td className="num">{s.missed_rebate_usd > 0 ? <Badge tone="warn">{usd(s.missed_rebate_usd)}</Badge> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
    </section>
  );
}

function Rebalance() {
  const [rows, setRows] = useState<RebalanceProposal[] | null>(null);
  const [markup, setMarkup] = useState<number | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.rebalance().then(
      (r) => {
        setRows(r.proposals);
        setMarkup(r.transfer_markup_pct);
      },
      (x) => setErr(String(x)),
    );
  }, []);
  return (
    <section>
      <h3>Shortage rebalancing</h3>
      <p className="small">
        Plants below safety stock, supplied from plants with spare stock, priced at the arm&apos;s-length transfer
        markup ({markup ?? "—"}%). Each proposal goes through the firewall as an intercompany transfer when acted on.
      </p>
      <ErrorNote error={err} />
      {rows ? (
        <table>
          <thead>
            <tr>
              <th>SKU</th>
              <th>From</th>
              <th>To</th>
              <th className="num">Quantity</th>
              <th className="num">Transfer price</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((p, i) => (
              <tr key={i}>
                <td>{p.uecp_sku_id}</td>
                <td>{p.supplying_plant ?? <Badge tone="bad">no spare stock</Badge>}</td>
                <td>{p.receiving_plant}</td>
                <td className="num">{p.quantity ?? p.unfilled_quantity}</td>
                <td className="num">{p.transfer_price_usd != null ? usd(p.transfer_price_usd) : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}

export default function ManufacturingPage() {
  return (
    <>
      <h2>Manufacturing</h2>
      <Eco />
      <Rebates />
      <Rebalance />
    </>
  );
}
