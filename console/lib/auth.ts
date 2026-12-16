"use client";

// Sign-in for the console.
//
// Production: OpenID Connect against the company's identity provider
// (authorization code + PKCE, via oidc-client-ts). Set NEXT_PUBLIC_OIDC_AUTHORITY
// and NEXT_PUBLIC_OIDC_CLIENT_ID; the API must trust the same issuer
// (UECP_OIDC_ISSUERS).
//
// Local development: NEXT_PUBLIC_UECP_DEV_LOGIN=true shows a form that asks the
// API for a token directly (the API must also run with UECP_DEV_LOGIN=true).

import { UserManager, WebStorageStateStore } from "oidc-client-ts";

const KEY = "uecp_token";

export const OIDC_AUTHORITY = process.env.NEXT_PUBLIC_OIDC_AUTHORITY ?? "";
export const OIDC_CLIENT_ID = process.env.NEXT_PUBLIC_OIDC_CLIENT_ID ?? "";
export const OIDC_SCOPE = process.env.NEXT_PUBLIC_OIDC_SCOPE ?? "openid email profile";
export const DEV_LOGIN = process.env.NEXT_PUBLIC_UECP_DEV_LOGIN === "true";

let manager: UserManager | null = null;

export function oidcManager(): UserManager | null {
  if (!OIDC_AUTHORITY || !OIDC_CLIENT_ID || typeof window === "undefined") return null;
  manager ??= new UserManager({
    authority: OIDC_AUTHORITY,
    client_id: OIDC_CLIENT_ID,
    redirect_uri: `${window.location.origin}/auth/callback`,
    post_logout_redirect_uri: `${window.location.origin}/login`,
    response_type: "code",
    scope: OIDC_SCOPE,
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
