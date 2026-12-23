"use client";

import { useState } from "react";
import { api, type ApiClient } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { Badge, ErrorNote, when } from "@/lib/ui";

const load = () => api.clients();
const ROLE_OPTIONS = ["agent", "viewer", "auditor"];

export default function Clients() {
  const { data, error, reload } = usePoll(load, 15000);
  const [name, setName] = useState("");
  const [roles, setRoles] = useState<string[]>(["agent"]);
  const [created, setCreated] = useState<ApiClient | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const act = async (call: Promise<ApiClient>, done: string) => {
    setErr(null);
    setNote(null);
    try {
      await call;
      setNote(done);
      await reload();
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      setCreated(await api.createClient(name, roles));
      setName("");
      await reload();
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x));
    }
  };

  return (
    <>
      <h1>API clients</h1>
      <p className="sub">
        Credentials for AI agents and systems that call the firewall. They exchange these for a token at{" "}
        <code>/oauth/token</code> (OAuth2 client credentials).
      </p>
      <ErrorNote error={error ?? err} />
      {note ? <div className="okbox">{note}</div> : null}

      <form className="toolbar" onSubmit={create}>
        <input placeholder="Name, e.g. Salesforce quote agent" value={name} onChange={(e) => setName(e.target.value)} />
        {ROLE_OPTIONS.map((r) => (
          <label key={r} className="row small">
            <input
              type="checkbox"
              checked={roles.includes(r)}
              onChange={(e) => setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))}
            />
            {r}
          </label>
        ))}
        <button className="primary" disabled={!name || roles.length === 0}>
          Create client
        </button>
      </form>

      {created?.client_secret ? (
        <div className="okbox">
          Created <b>{created.name}</b>. Copy the secret now; it will not be shown again.
          <div className="mono">client_id: {created.client_id}</div>
          <div className="mono">client_secret: {created.client_secret}</div>
        </div>
      ) : null}

      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Client ID</th>
            <th>Roles</th>
            <th>Created</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(data ?? []).map((c) => (
            <tr key={c.client_id}>
              <td>{c.name}</td>
              <td className="mono">{c.client_id}</td>
              <td>{c.roles.join(", ")}</td>
              <td className="nowrap">
                {when(c.created_at)}
                <div className="small">{c.created_by}</div>
              </td>
              <td>{c.disabled ? <Badge tone="bad">disabled</Badge> : <Badge tone="ok">active</Badge>}</td>
              <td>
                {c.disabled ? null : (
                  <span className="row">
                    <button
                      title="Refuse every token this client holds now. It can fetch a new one with its secret."
                      onClick={() =>
                        void act(api.revokeClientTokens(c.client_id), `Tokens held by ${c.name} no longer work.`)
                      }
                    >
                      Revoke tokens
                    </button>
                    <button onClick={() => void act(api.disableClient(c.client_id), `${c.name} is disabled.`)}>
                      Disable
                    </button>
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
