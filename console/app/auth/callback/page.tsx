"use client";

import { useEffect, useState } from "react";
import { oidcManager, setToken } from "@/lib/auth";

export default function Callback() {
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const m = oidcManager();
    if (!m) {
      setError("Single sign-on is not configured.");
      return;
    }
    m.signinRedirectCallback()
      .then((user) => {
        setToken(user.access_token);
        window.location.replace("/");
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)));
  }, []);
  return error ? <div className="error">Sign-in failed: {error}</div> : <p>Signing you in…</p>;
}
