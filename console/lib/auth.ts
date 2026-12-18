"use client";

// Sign-in for the console.
//
// Production: OpenID Connect against the company's identity provider
// (authorization code + PKCE, via oidc-client-ts). Set UECP_OIDC_AUTHORITY
// and UECP_OIDC_CLIENT_ID on the console container (read at runtime, see
// lib/config.ts); the API must trust the same issuer (UECP_OIDC_ISSUERS).
//
// Local development: UECP_DEV_LOGIN=true shows a form that asks the API for a
// token directly (the API must also run with UECP_DEV_LOGIN=true).

import { UserManager, WebStorageStateStore } from "oidc-client-ts";
import { runtimeConfig } from "./config";

const KEY = "uecp_token";

export const devLogin = (): boolean => runtimeConfig().devLogin;

let manager: UserManager | null = null;

export function oidcManager(): UserManager | null {
  if (typeof window === "undefined") return null;
  const { oidcAuthority, oidcClientId, oidcScope } = runtimeConfig();
  if (!oidcAuthority || !oidcClientId) return null;
  manager ??= new UserManager({
    authority: oidcAuthority,
    client_id: oidcClientId,
    redirect_uri: `${window.location.origin}/auth/callback`,
    post_logout_redirect_uri: `${window.location.origin}/login`,
    response_type: "code",
    scope: oidcScope,
    userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  });
  return manager;
}

export function getToken(): string | null {
  return typeof window === "undefined" ? null : window.sessionStorage.getItem(KEY);
}

export function setToken(token: string): void {
  window.sessionStorage.setItem(KEY, token);
}

export async function signOut(): Promise<void> {
  window.sessionStorage.removeItem(KEY);
  const m = oidcManager();
  if (m && (await m.getUser())) {
    await m.signoutRedirect();
    return;
  }
  window.location.href = "/login";
}
