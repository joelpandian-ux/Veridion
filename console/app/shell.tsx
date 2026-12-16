"use client";

import { usePathname } from "next/navigation";
import { SessionProvider } from "@/lib/session";
import { Nav } from "./nav";

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const bare = path === "/login" || path === "/auth/callback";
  return (
    <SessionProvider>
      {bare ? (
        <main className="bare">{children}</main>
      ) : (
        <div className="shell">
          <Nav />
          <main>{children}</main>
        </div>
      )}
    </SessionProvider>
  );
}
