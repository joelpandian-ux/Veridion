"use client";

import type { UserManager } from "oidc-client-ts";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { devLogin, oidcManager, setToken } from "@/lib/auth";

const ROLE_CHOICES = [
  ["admin", "Admin (everything except acting as an agent)"],
  ["approver", "Approver"],
  ["approval_admin", "Approval admin (decide any ticket)"],
  ["policy_admin", "Policy admin"],
  ["viewer", "Viewer"],
] as const;

export default function Login() {
  // Exists only in the browser, so read it after the first render matches the server's.
  const [sso, setSso] = useState<UserManager | null>(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    setSso(oidcManager());
    setReady(true);
  }, []);
  const DEV_LOGIN = devLogin();
  const [email, setEmail] = useState("you@example.com");
  const [tenant, setTenant] = useState("tnt_global_mfg_retail_01");
  const [roles, setRoles] = useState<string[]>(["admin"]);
  const [error, setError] = useState<string | null>(null);

  const devSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const { access_token } = await api.devLogin(email, tenant, roles);
      setToken(access_token);
      window.location.href = "/";
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="login">
      <h1>Veridion</h1>
      <p className="sub">Sign in to the governance console.</p>
      {error ? <div className="error">{error}</div> : null}

      {sso ? (
        <button className="primary wide" onClick={() => void sso.signinRedirect()}>
          Sign in with your company account
        </button>
      ) : null}

      {DEV_LOGIN ? (
        <form onSubmit={devSignIn} className="card stack">
          <div className="small">
            <b>Development sign-in.</b> No password: only for local use with UECP_DEV_LOGIN.
          </div>
          <label>
            Email
            <input value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
          <label>
            Tenant
            <input value={tenant} onChange={(e) => setTenant(e.target.value)} />
          </label>
          <fieldset>
            <legend>Roles</legend>
            {ROLE_CHOICES.map(([r, label]) => (
              <label key={r} className="row">
                <input
                  type="checkbox"
                  checked={roles.includes(r)}
                  onChange={(e) =>
                    setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))
                  }
                />
                {label}
              </label>
            ))}
          </fieldset>
          <button className="primary" type="submit">
            Sign in
          </button>
        </form>
      ) : null}

      {ready && !sso && !DEV_LOGIN ? (
        <div className="error">
          No sign-in method is configured. Set UECP_OIDC_AUTHORITY and UECP_OIDC_CLIENT_ID on the
          console (or UECP_DEV_LOGIN=true for local development).
        </div>
      ) : null}
    </div>
  );
}
