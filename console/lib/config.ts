// Runtime configuration for the console.
//
// The server reads these from its environment on every request and embeds them
// in the page (see app/layout.tsx), so one published image works for every
// deployment: set UECP_API_URL, UECP_OIDC_AUTHORITY, UECP_OIDC_CLIENT_ID,
// UECP_OIDC_SCOPE and UECP_DEV_LOGIN on the console container. The older
// build-time NEXT_PUBLIC_* variables still work as a fallback.

export interface RuntimeConfig {
  apiUrl: string;
  oidcAuthority: string;
  oidcClientId: string;
  oidcScope: string;
  devLogin: boolean;
}

export const CONFIG_ELEMENT_ID = "uecp-config";

function buildTime(): RuntimeConfig {
  return {
    apiUrl: process.env.NEXT_PUBLIC_UECP_API_URL ?? "http://localhost:8443",
    oidcAuthority: process.env.NEXT_PUBLIC_OIDC_AUTHORITY ?? "",
    oidcClientId: process.env.NEXT_PUBLIC_OIDC_CLIENT_ID ?? "",
    oidcScope: process.env.NEXT_PUBLIC_OIDC_SCOPE ?? "openid email profile",
    devLogin: process.env.NEXT_PUBLIC_UECP_DEV_LOGIN === "true",
  };
}

/** Server side only: the container's environment, falling back to build-time values. */
export function serverConfig(): RuntimeConfig {
  const b = buildTime();
  const env = process.env;
  return {
    apiUrl: env.UECP_API_URL || b.apiUrl,
    oidcAuthority: env.UECP_OIDC_AUTHORITY || b.oidcAuthority,
    oidcClientId: env.UECP_OIDC_CLIENT_ID || b.oidcClientId,
    oidcScope: env.UECP_OIDC_SCOPE || b.oidcScope,
    devLogin: env.UECP_DEV_LOGIN ? env.UECP_DEV_LOGIN === "true" : b.devLogin,
  };
}

let cached: RuntimeConfig | null = null;

/** The active configuration, on the server or in the browser. */
export function runtimeConfig(): RuntimeConfig {
  if (typeof window === "undefined") return serverConfig();
  if (cached) return cached;
  const el = document.getElementById(CONFIG_ELEMENT_ID);
  try {
    cached = el?.textContent ? { ...buildTime(), ...JSON.parse(el.textContent) } : buildTime();
  } catch {
    cached = buildTime();
  }
  return cached as RuntimeConfig;
}

/** JSON safe to place inside a <script> element. */
export function configScript(c: RuntimeConfig): string {
  return JSON.stringify(c).replace(/</g, "\\u003c");
}
