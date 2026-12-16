"use client";

import { createContext, useContext, useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { api, type Me, Unauthorized } from "./api";
import { getToken } from "./auth";

const SessionContext = createContext<Me | null>(null);

const PUBLIC_PATHS = ["/login", "/auth/callback"];

/** Loads the signed-in user, or sends the browser to /login. */
export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);
  const path = usePathname();
  const router = useRouter();
  const isPublic = PUBLIC_PATHS.includes(path);

  useEffect(() => {
    if (isPublic) return;
    if (!getToken()) {
      router.replace("/login");
      return;
    }
    api
      .me()
      .then(setMe)
      .catch((e) => {
        if (e instanceof Unauthorized) router.replace("/login");
        else setError(e instanceof Error ? e.message : String(e));
      });
  }, [isPublic, path, router]);

  if (isPublic) return <>{children}</>;
  if (error) return <div className="error">Can&apos;t reach the UECP API. {error}</div>;
  if (!me) return <div className="small">Loading…</div>;
  return <SessionContext.Provider value={me}>{children}</SessionContext.Provider>;
}

export function useMe(): Me {
  const me = useContext(SessionContext);
  if (!me) throw new Error("useMe outside SessionProvider");
  return me;
}

export function useCan(permission: string): boolean {
  const me = useContext(SessionContext);
  return !!me?.permissions.includes(permission);
}
