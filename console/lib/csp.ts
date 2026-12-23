import type { RuntimeConfig } from "./config";

function origin(url: string): string | null {
  try {
    const o = new URL(url).origin;
    return o === "null" ? null : o;
  } catch {
    return null;
  }
}

/**
 * Content-Security-Policy for one page view.
 *
 * Only scripts carrying this response's nonce run, and the page can talk only
 * to the API and the identity provider, so an injected script can neither run
 * nor send the session token elsewhere. `extraConnect` is for providers that
 * serve tokens from another host than the issuer (Google, for example).
 */
export function contentSecurityPolicy(nonce: string, c: RuntimeConfig, extraConnect = "", dev = false): string {
  const connect = [c.apiUrl, c.oidcAuthority, ...extraConnect.split(",")]
    .map((u) => origin(u.trim()))
    .filter((o): o is string => o !== null);
  return [
    "default-src 'self'",
    // React needs eval in development only.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src-elem 'self' ${dev ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "style-src-attr 'unsafe-inline'", // React style props, e.g. bar widths
    `connect-src ${["'self'", ...new Set(connect), ...(dev ? ["ws:"] : [])].join(" ")}`,
    "img-src 'self' data:",
    "object-src 'none'",
    "frame-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join("; ");
}
