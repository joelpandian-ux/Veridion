import { NextResponse, type NextRequest } from "next/server";
import { serverConfig } from "@/lib/config";
import { contentSecurityPolicy } from "@/lib/csp";

// Runs for every page. Next.js reads the nonce from the request's policy and
// puts it on its own scripts. The other security headers are in next.config.ts.
export function proxy(request: NextRequest) {
  const nonce = crypto.randomUUID().replaceAll("-", "");
  const csp = contentSecurityPolicy(
    nonce,
    serverConfig(),
    process.env.UECP_CSP_CONNECT_EXTRA,
    process.env.NODE_ENV === "development",
  );
  const headers = new Headers(request.headers);
  headers.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = { matcher: "/((?!_next/static|_next/image).*)" };
