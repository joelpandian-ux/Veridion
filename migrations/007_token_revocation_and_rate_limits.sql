-- Tokens a client was issued before this moment (Unix seconds) are refused.
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS tokens_valid_after double precision NOT NULL DEFAULT 0;

-- Rate-limit buckets shared by every API process. Unlogged: losing them in a
-- crash only refills the buckets, and it keeps the writes cheap.
CREATE UNLOGGED TABLE IF NOT EXISTS rate_limits (
    key         text PRIMARY KEY,
    tokens      double precision NOT NULL,
    updated_at  timestamptz NOT NULL
);

-- Take up to p_want tokens. Returns how many were granted and, if none, the
-- seconds until one is available. Runs as the table owner, so the app role
-- needs no rights on the table itself.
CREATE OR REPLACE FUNCTION rate_limit_take(
    p_key text, p_per_min double precision, p_burst double precision, p_want integer,
    OUT granted integer, OUT wait_s double precision
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    available double precision;
    ts timestamptz;
BEGIN
    INSERT INTO rate_limits VALUES (p_key, p_burst, clock_timestamp()) ON CONFLICT DO NOTHING;
    SELECT tokens, updated_at INTO available, ts FROM rate_limits WHERE key = p_key FOR UPDATE;
    available := least(p_burst, coalesce(available, p_burst)
        + greatest(0, extract(epoch FROM clock_timestamp() - coalesce(ts, clock_timestamp())))
          * p_per_min / 60);
    granted := least(p_want, floor(available)::integer);
    wait_s := CASE WHEN granted > 0 THEN 0 ELSE (1 - available) * 60 / p_per_min END;
    UPDATE rate_limits SET tokens = available - granted, updated_at = clock_timestamp()
        WHERE key = p_key;
    -- Buckets idle for an hour are full again: drop some of them now and then.
    IF random() < 0.01 THEN
        DELETE FROM rate_limits WHERE key IN (
            SELECT key FROM rate_limits WHERE updated_at < clock_timestamp() - interval '1 hour'
            LIMIT 1000 FOR UPDATE SKIP LOCKED);
    END IF;
END;
$$;
