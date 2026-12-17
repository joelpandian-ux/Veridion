"use client";

import { useCallback, useEffect, useState } from "react";
import { api, type ArchiveReport, type EdgeNode } from "@/lib/api";
import { Badge, ErrorNote, when } from "@/lib/ui";
import { useCan } from "@/lib/session";

export default function EdgePage() {
  const [nodes, setNodes] = useState<EdgeNode[] | null>(null);
  const [current, setCurrent] = useState<number | null>(null);
  const [archive, setArchive] = useState<ArchiveReport | null>(null);
  const [archiveNote, setArchiveNote] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const canSeal = useCan("archive");

  const load = useCallback(async () => {
    try {
      const n = await api.edgeNodes();
      setNodes(n.nodes);
      setCurrent(n.current_bundle_version);
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
    try {
      setArchive(await api.archive());
      setArchiveNote(null);
    } catch (x) {
      setArchiveNote(x instanceof Error && x.message.startsWith("404") ? "No audit archive is configured." : String(x));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const seal = async () => {
    await api.sealArchive();
    await load();
  };

  return (
    <>
      <h1>Edge nodes and archive</h1>
      <p className="sub">
        Edge nodes run inside customer networks. They pull signed policy bundles over mutual TLS, keep enforcing for up to
        72 hours if the link drops, and report only hashes of their audit chain. The archive seals the chain into
        write-once storage.
      </p>
      <ErrorNote error={err} />
      <h3>Fleet {current != null ? <span className="small">(current policy version {current})</span> : null}</h3>
      {nodes && nodes.length === 0 ? <p className="small">No edge node has reported yet.</p> : null}
      {nodes && nodes.length ? (
        <table>
          <thead>
            <tr>
              <th>Edge</th>
              <th>Status</th>
              <th>Policy bundle</th>
              <th>Offline until</th>
              <th>Audit chain head</th>
              <th>Decisions</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {nodes.map((n) => (
              <tr key={n.edge_id}>
                <td>{n.edge_id}</td>
                <td>
                  {n.anomalies.length ? (
                    <Badge tone="bad">Tampering suspected</Badge>
                  ) : n.online ? (
                    <Badge tone="ok">Online</Badge>
                  ) : (
                    <Badge tone="warn">Offline</Badge>
                  )}
                  {n.anomalies.map((a) => (
                    <div key={a} className="small">
                      {a}
                    </div>
                  ))}
                </td>
                <td>
                  v{n.bundle_version ?? "—"}{" "}
                  {n.bundle_behind ? <Badge tone="warn">{n.bundle_behind} behind</Badge> : <Badge tone="ok">current</Badge>}
                </td>
                <td>{when(n.bundle_expires_at)}</td>
                <td className="mono">
                  #{n.chain_head_seq} {n.chain_head_hash?.slice(0, 12)}
                </td>
                <td className="small">
                  {Object.entries(n.decisions)
                    .map(([k, v]) => `${k}: ${v}`)
                    .join(", ") || "—"}
                </td>
                <td>{when(n.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}

      <h3>Sealed audit archive</h3>
      {archiveNote ? <p className="small">{archiveNote}</p> : null}
      {archive ? (
        <>
          <div className="cards">
            <div className="card">
              <div className="label">Storage</div>
              <div className="value" style={{ fontSize: 16 }}>{archive.sink.worm}</div>
              <div className="small">{archive.sink.bucket ?? archive.sink.root}</div>
            </div>
            <div className="card">
              <div className="label">Sealed through</div>
              <div className="value">#{archive.sealed_through_seq}</div>
              <div className="small">{archive.unsealed} entries waiting</div>
            </div>
            <div className="card">
              <div className="label">Verification</div>
              <div className="value">{archive.intact ? <Badge tone="ok">Intact</Badge> : <Badge tone="bad">Broken</Badge>}</div>
              <div className="small">{archive.segments.length} segments re-checked</div>
            </div>
          </div>
          {archive.problems.map((p) => (
            <div key={p} className="error">
              {p}
            </div>
          ))}
          {canSeal && archive.unsealed > 0 ? (
            <button className="primary" onClick={() => void seal()}>
              Seal now
            </button>
          ) : null}
          {archive.segments.length ? (
            <table>
              <thead>
                <tr>
                  <th>Segment</th>
                  <th>Entries</th>
                  <th>Sealed</th>
                  <th>Locked until</th>
                </tr>
              </thead>
              <tbody>
                {archive.segments.map((s) => (
                  <tr key={s.key}>
                    <td className="mono">
                      #{s.first_seq}–#{s.last_seq}
                    </td>
                    <td>{s.entries}</td>
                    <td>{when(s.sealed_at)}</td>
                    <td>{when(s.retain_until)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
        </>
      ) : null}
    </>
  );
}
