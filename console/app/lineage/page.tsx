"use client";

import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api, type Lineage, type LineageNode } from "@/lib/api";
import { useCan } from "@/lib/session";
import { Badge, ErrorNote, when } from "@/lib/ui";

// Left-to-right columns: where it came from, who and what judged it, what happened next.
const COLUMNS: { title: string; types: string[] }[] = [
  { title: "Source", types: ["source_record", "canonical_event", "tool_call", "actor"] },
  { title: "Rules", types: ["sop_draft", "policy.published", "policy.activated", "policy_set", "policy"] },
  { title: "Decision", types: ["evaluation"] },
  { title: "Approval", types: ["approval_ticket", "approval_decision"] },
  {
    title: "Write and undo",
    types: ["write", "rollback", "write.rollback_requested", "write.rolled_back", "write.rollback_failed"],
  },
];

function tone(n: LineageNode): "ok" | "warn" | "bad" | "muted" {
  const d = n.detail as Record<string, unknown>;
  if (n.type === "policy") return d.result === "violated" ? "bad" : "ok";
  if (n.type === "evaluation") {
    return d.decision === "ALLOW_COMMIT" ? "ok" : d.decision === "HARD_BLOCK" ? "bad" : "warn";
  }
  if (n.type === "approval_decision") return d.status === "APPROVED" ? "ok" : "bad";
  if (n.type === "write.rolled_back") return "ok";
  if (n.type === "write.rollback_failed") return "bad";
  return "muted";
}

function NodeCard({ n, incoming }: { n: LineageNode; incoming: string[] }) {
  const d = n.detail as Record<string, unknown>;
  return (
    <div className="card lnode">
      <div className="row">
        <Badge tone={tone(n)}>{n.type.replaceAll("_", " ")}</Badge>
      </div>
      <b>{n.label}</b>
      {typeof d.message === "string" ? <div className="small">{d.message}</div> : null}
      {typeof d.reason === "string" && d.reason ? <div className="small">Reason: {d.reason}</div> : null}
      {incoming.length ? <div className="small">{incoming.join(", ")}</div> : null}
      {n.recorded_at ? <div className="small">{when(n.recorded_at)}</div> : null}
      {n.entry_hash ? (
        <div className="small mono" title="Audit vault entry hash">
          {n.entry_hash.slice(0, 18)}…
        </div>
      ) : null}
    </div>
  );
}

function Graph({ g, onRollback }: { g: Lineage; onRollback: (token: string) => void }) {
  const canRollback = useCan("rollback");
  const rel = (id: string) => g.edges.filter((e) => e.target === id).map((e) => e.relation.replaceAll("_", " "));
  const rb = g.nodes.find((n) => n.type === "rollback");
  const rbDone = g.nodes.some((n) => n.type.startsWith("write.roll"));
  return (
    <>
      <div className="lineage">
        {COLUMNS.map((c) => (
          <div key={c.title} className="lcol">
            <h3>{c.title}</h3>
            {g.nodes
              .filter((n) => c.types.includes(n.type))
              .map((n) => (
                <NodeCard key={n.id} n={n} incoming={rel(n.id)} />
              ))}
          </div>
        ))}
      </div>
      {rb && canRollback && !rbDone ? (
        <div className="toolbar">
          <button onClick={() => onRollback(String((rb.detail as Record<string, unknown>).token))}>
            Undo this write
          </button>
          <span className="small">The agent gateway runs the compensating action and reports back.</span>
        </div>
      ) : null}
    </>
  );
}

function Evidence() {
  const [from, setFrom] = useState(() => new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10));
  const [to, setTo] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const download = async () => {
    setErr(null);
    try {
      const text = await api.auditExport(from, to || undefined);
      const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `uecp-evidence-${from}${to ? `-to-${to}` : ""}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };
  return (
    <section>
      <h2>Evidence export</h2>
      <p className="small">
        A signed bundle of every audit record in the window. Auditors check it offline with{" "}
        <span className="mono">scripts/verify_audit_export.py</span> and the public key from Policies.
      </p>
      <div className="toolbar">
        <label className="small">From</label>
        <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
        <label className="small">To (optional)</label>
        <input type="date" value={to} onChange={(e) => setTo(e.target.value)} />
        <button onClick={() => void download()}>Download signed evidence</button>
      </div>
      <ErrorNote error={err} />
    </section>
  );
}

function LineagePage() {
  const params = useSearchParams();
  const [id, setId] = useState(params.get("id") ?? "");
  const [g, setG] = useState<Lineage | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = async (eid: string) => {
    setErr(null);
    setNote(null);
    try {
      setG(await api.lineage(eid.trim()));
    } catch (x) {
      setG(null);
      setErr(x instanceof Error ? x.message : String(x));
    }
  };
  useEffect(() => {
    const first = params.get("id");
    if (first) void load(first);
  }, [params]);

  return (
    <>
      <h1>Lineage and evidence</h1>
      <p className="sub">
        For any decision: the source record, the rules and policy version that judged it, who approved it, what was
        written, and how to undo it. Every box links to a record in the tamper-evident audit vault.
      </p>
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          void load(id);
        }}
      >
        <input placeholder="Evaluation id, e.g. eval_…" value={id} onChange={(e) => setId(e.target.value)} size={40} />
        <button className="primary" disabled={!id.trim()}>
          Show lineage
        </button>
      </form>
      <ErrorNote error={err} />
      {note ? <div className="okbox">{note}</div> : null}
      {g ? (
        <Graph
          g={g}
          onRollback={(token) =>
            void api
              .requestRollback(token)
              .then(() => setNote("Rollback requested. It shows here once the gateway reports back."))
              .then(() => load(g.evaluation_id))
              .catch((x) => setErr(x instanceof Error ? x.message : String(x)))
          }
        />
      ) : null}
      <Evidence />
    </>
  );
}

export default function Page() {
  return (
    <Suspense>
      <LineagePage />
    </Suspense>
  );
}
