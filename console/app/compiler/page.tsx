"use client";

import { useState } from "react";
import { api, type CompiledRule, type PolicyDraftFull } from "@/lib/api";
import { useCan, useMe } from "@/lib/session";
import { usePoll } from "@/lib/usePoll";
import { Badge, DecisionBadge, ErrorNote, when } from "@/lib/ui";

const loadDrafts = () => api.drafts();

const STATUS_TONE = { DRAFT: "warn", APPROVED: "ok", REJECTED: "muted" } as const;

function toBase64(buf: ArrayBuffer): string {
  let s = "";
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function RuleCard({ r }: { r: CompiledRule }) {
  const e = r.extracted;
  const errors = r.issues.filter((i) => i.level === "error");
  const warnings = r.issues.filter((i) => i.level === "warning");
  const passed = r.tests.filter((t) => t.passed).length;
  return (
    <div className={`card rule ${r.policy ? "" : "rejected"}`}>
      <div className="row">
        <b>{e.title}</b>
        {r.policy ? <Badge tone="ok">compiled</Badge> : <Badge tone="bad">left out</Badge>}
        <Badge tone="muted">{e.rule_type}</Badge>
        <Badge tone="muted">{e.severity}</Badge>
        {r.replaces ? <span className="small">updates {r.replaces}</span> : null}
        {r.policy && !r.replaces ? <span className="small">new {r.policy.policy_id}</span> : null}
      </div>
      <blockquote>“{e.source_quote}”</blockquote>
      {r.policy ? <p>{r.policy.explanation}</p> : null}
      {errors.map((i) => (
        <div key={i.code + i.message} className="issue bad">
          {i.message}
        </div>
      ))}
      {warnings.map((i) => (
        <div key={i.code + i.message} className="issue warn">
          {i.message}
        </div>
      ))}
      {r.tests.length ? (
        <div className="small">
          Generated tests: {passed} of {r.tests.length} passed ({r.tests.map((t) => t.case).join("; ")})
        </div>
      ) : null}
    </div>
  );
}

function DraftView({ d, onChange }: { d: PolicyDraftFull; onChange: (d: PolicyDraftFull) => void }) {
  const me = useMe();
  const canWrite = useCan("policy_write");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const s = d.result.summary;
  const impact = d.result.impact;
  const own = d.created_by === (me.email ?? me.subject);

  const review = async (approve: boolean) => {
    setBusy(true);
    setErr(null);
    try {
      onChange(await api.reviewDraft(d.draft_id, approve, note));
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <h2>
        {d.filename} <Badge tone={STATUS_TONE[d.status]}>{d.status.toLowerCase()}</Badge>
      </h2>
      <p className="small">
        Compiled by {d.created_by} on {when(d.created_at)} against policy set v{d.base_version} · extractor{" "}
        {d.extractor} · document sha256 {d.document_sha256.slice(0, 12)}…
      </p>
      <div className="cards">
        <div className="card"><div className="label">Rules found</div><div className="value">{s.extracted}</div></div>
        <div className="card"><div className="label">Compiled</div><div className="value">{s.compiled}</div></div>
        <div className="card"><div className="label">Left out by checks</div><div className="value">{s.rejected}</div></div>
        <div className="card"><div className="label">Warnings to review</div><div className="value">{s.warnings}</div></div>
        <div className="card">
          <div className="label">Recent decisions that would change</div>
          <div className="value">
            {impact.error ? "—" : `${impact.changed ?? 0} / ${impact.replayed ?? 0}`}
          </div>
        </div>
      </div>

      {d.result.rules.map((r) => (
        <RuleCard key={r.index} r={r} />
      ))}

      {d.result.unsupported_statements.length ? (
        <>
          <h3>Policy statements no rule type covers yet</h3>
          <ul>
            {d.result.unsupported_statements.map((u) => (
              <li key={u} className="small">{u}</li>
            ))}
          </ul>
        </>
      ) : null}

      {d.result.conflicts.length ? (
        <>
          <h3>Conflicts in the resulting policy set</h3>
          {d.result.conflicts.map((c) => (
            <div key={c.message} className="issue warn">{c.message}</div>
          ))}
        </>
      ) : null}

      {impact.changes?.length ? (
        <>
          <h3>Decisions that would change</h3>
          <table>
            <thead><tr><th>Evaluation</th><th>When</th><th>Before</th><th>After</th></tr></thead>
            <tbody>
              {impact.changes.map((c) => (
                <tr key={c.evaluation_id}>
                  <td className="mono">{c.evaluation_id}</td>
                  <td className="nowrap">{when(c.recorded_at)}</td>
                  <td><DecisionBadge decision={c.before} /></td>
                  <td><DecisionBadge decision={c.after} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : null}

      {d.status === "DRAFT" && canWrite ? (
        own ? (
          <p className="small">You compiled this draft, so another policy admin has to review it.</p>
        ) : (
          <div className="toolbar">
            <input placeholder="Review note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
            <button className="primary" disabled={busy || s.compiled === 0} onClick={() => void review(true)}>
              Approve and publish
            </button>
            <button disabled={busy} onClick={() => void review(false)}>Reject</button>
          </div>
        )
      ) : null}
      {d.status !== "DRAFT" ? (
        <div className={d.status === "APPROVED" ? "okbox" : "small"}>
          {d.status === "APPROVED"
            ? `Approved by ${d.reviewed_by} and published as policy set v${d.published_version}. Signed ${d.signature?.key_id ?? ""}.`
            : `Rejected by ${d.reviewed_by}.`}
          {d.review_note ? ` Note: ${d.review_note}` : ""}
        </div>
      ) : null}
      <ErrorNote error={err} />
      <details>
        <summary>Document text</summary>
        <pre className="doc">{d.document_text}</pre>
      </details>
    </section>
  );
}

export default function Compiler() {
  const { data, error, reload } = usePoll(loadDrafts, 15000);
  const canWrite = useCan("policy_write");
  const [selected, setSelected] = useState<PolicyDraftFull | null>(null);
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const compile = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const d = file
        ? await api.compile(file.name, { content_b64: toBase64(await file.arrayBuffer()) })
        : await api.compile("pasted.txt", { text });
      setSelected(d);
      setText("");
      setFile(null);
      await reload();
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    } finally {
      setBusy(false);
    }
  };

  const open = async (id: string) => {
    setErr(null);
    try {
      setSelected(await api.draft(id));
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };

  return (
    <>
      <h1>Policy compiler</h1>
      <p className="sub">
        Upload a pricing, credit or transfer-pricing SOP. Claude proposes rules, each tied to a quote from the
        document; rules whose quote or number is not in the document are left out. A second policy admin reviews
        the draft, and approval publishes a new signed policy set version.
      </p>
      <ErrorNote error={error ?? err} />

      {canWrite ? (
        <form className="compile" onSubmit={compile}>
          <input type="file" accept=".pdf,.txt,.md" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <span className="small">or paste the text</span>
          <textarea
            rows={5}
            placeholder="Paste SOP text here"
            value={text}
            onChange={(e) => setText(e.target.value)}
            disabled={!!file}
          />
          <button className="primary" disabled={busy || (!file && !text.trim())}>
            {busy ? "Compiling…" : "Compile"}
          </button>
        </form>
      ) : null}

      <table>
        <thead>
          <tr><th>Document</th><th>Compiled</th><th>Rules</th><th>Status</th><th /></tr>
        </thead>
        <tbody>
          {(data ?? []).map((d) => (
            <tr key={d.draft_id} className={selected?.draft_id === d.draft_id ? "selected" : ""}>
              <td>{d.filename}</td>
              <td className="nowrap">
                {when(d.created_at)}
                <div className="small">{d.created_by}</div>
              </td>
              <td>
                {d.summary.compiled} compiled
                {d.summary.rejected ? `, ${d.summary.rejected} left out` : ""}
              </td>
              <td>
                <Badge tone={STATUS_TONE[d.status]}>{d.status.toLowerCase()}</Badge>
                {d.published_version ? <span className="small"> v{d.published_version}</span> : null}
              </td>
              <td><button onClick={() => void open(d.draft_id)}>Open</button></td>
            </tr>
          ))}
        </tbody>
      </table>

      {selected ? (
        <DraftView
          d={selected}
          onChange={(d) => {
            setSelected(d);
            void reload();
          }}
        />
      ) : null}
    </>
  );
}
