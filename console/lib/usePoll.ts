"use client";

import { useCallback, useEffect, useState } from "react";
import { Unauthorized } from "./api";

/** Fetch on mount and every `intervalMs`; returns data, error and a manual reload. */
export function usePoll<T>(fn: () => Promise<T>, intervalMs = 5000) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await fn());
      setError(null);
    } catch (e) {
      if (e instanceof Unauthorized) {
        window.location.href = "/login";
        return;
      }
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [fn]);

  useEffect(() => {
    void load();
    const id = setInterval(() => void load(), intervalMs);
    return () => clearInterval(id);
  }, [load, intervalMs]);

  return { data, error, reload: load };
}
