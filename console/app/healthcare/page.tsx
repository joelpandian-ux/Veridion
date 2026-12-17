"use client";

import { useCallback, useEffect, useState } from "react";
import { api, type RecallRecord } from "@/lib/api";
import { useCan } from "@/lib/session";
import { ErrorNote, when } from "@/lib/ui";

const SAMPLE_HL7 = [
  "MSH|^~\\&|EPIC|CARE|CRM|MKT|202612170830||ADT^A08|MSG00001|P|2.5.1",
  "PID|1||00418827^^^CARE^MR||OKAFOR^ADAEZE^N||19610704|F|||1200 MISSION ST^^SAN FRANCISCO^CA^94103^USA||(415)555-0142",
  "DG1|1||M17.11^Unilateral primary osteoarthritis, right knee^I10",
].join("\n");

function Recalls() {
  const canDecide = useCan("decide");
  const [rows, setRows] = useState<RecallRecord[]>([]);
  const [lot, setLot] = useState("LOT-8841-X");
  const [reason, setReason] = useState("Manufacturer notice: thread defect, FDA Class II");
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(() => api.recalls().then(setRows, (x) => setErr(String(x))), []);
  useEffect(() => {
    void load();
  }, [load]);
  const issue = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      await api.issueRecall(lot, reason);
      await load();
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };
  const latest = rows[0];
  return (
    <section>
      <h3>Lot recall quarantine</h3>
      <p className="small">
        Blocks the lot in every facility&apos;s ERP, opens returns, and routes outreach for patients who received it to
        their clinic&apos;s coordinator, by patient token only. From then on the firewall blocks orders and transfers of
        the lot.
      </p>
      {canDecide ? (
        <form className="toolbar" onSubmit={issue}>
          <input value={lot} onChange={(e) => setLot(e.target.value)} aria-label="Lot" />
          <input style={{ minWidth: 380 }} value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason" />
          <button className="primary">Issue recall</button>
        </form>
      ) : null}
      <ErrorNote error={err} />
      {latest ? (
        <>
          <div className="cards">
            {Object.entries(latest.plan.units).map(([k, v]) => (
              <div className="card" key={k}>
                <div className="label">{k.replace("_", " ")}</div>
                <div className="value">{v}</div>
              </div>
            ))}
            <div className="card">
              <div className="label">Traced in</div>
              <div className="value">{latest.plan.trace_ms} ms</div>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                <th>Clinic</th>
                <th>Coordinator</th>
                <th>Patient token</th>
                <th>Procedure</th>
              </tr>
            </thead>
            <tbody>
              {latest.plan.patient_outreach.map((o) => (
                <tr key={o.patient_token}>
                  <td>{o.clinic}</td>
                  <td>{o.assignee}</td>
                  <td>
                    <code>{o.patient_token}</code>
                  </td>
                  <td>{o.procedure}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}
      {rows.length ? (
        <table>
          <thead>
            <tr>
              <th>Recall</th>
              <th>Lot</th>
              <th>Reason</th>
              <th>Issued by</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.recall_id}>
                <td>{r.recall_id}</td>
                <td>{r.lot_number}</td>
                <td>{r.reason}</td>
                <td>{r.issued_by}</td>
                <td>{when(r.issued_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="small">No recalls issued.</p>
      )}
    </section>
  );
}

function Redaction() {
  const [hl7, setHl7] = useState(SAMPLE_HL7);
  const [out, setOut] = useState<{ hl7?: string; phi_fields: string[] } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async () => {
    setErr(null);
    try {
      setOut(await api.redactPhi({ hl7 }));
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };
  return (
    <section>
      <h3>PHI tokenization preview</h3>
      <p className="small">
        What a CRM or marketing tool receives when an agent syncs a patient record. Tokens keep the format (digits stay
        digits, length is unchanged) so downstream validation still works. Nothing here is stored.
      </p>
      <textarea rows={4} style={{ width: "100%", fontFamily: "monospace" }} value={hl7} onChange={(e) => setHl7(e.target.value)} />
      <div className="toolbar">
        <button className="primary" onClick={() => void run()}>
          Tokenize
        </button>
      </div>
      <ErrorNote error={err} />
      {out ? (
        <>
          <pre style={{ whiteSpace: "pre-wrap" }}>{out.hl7?.replaceAll("\r", "\n")}</pre>
          <p className="small">Fields tokenized: {out.phi_fields.join(", ")}</p>
        </>
      ) : null}
    </section>
  );
}

export default function HealthcarePage() {
  return (
    <>
      <h2>Healthcare</h2>
      <Recalls />
      <Redaction />
    </>
  );
}
