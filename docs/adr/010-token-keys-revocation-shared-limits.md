# ADR 010: Token keys, revocation and shared rate limits

Status: accepted (2026-12-23)

## Decision
- **Access tokens are signed with Ed25519**, not a shared HS256 secret. The
  first key in `UECP_TOKEN_SIGNING_KEYS` signs and every listed key verifies,
  chosen by `kid`. When it is set, HS256 tokens are refused outright, so an old
  secret left in the environment is worthless. HS256 stays for development.
- **Revocation is per API client**: a disabled flag and a "tokens issued before
  this are refused" time, both on the client's row. Each process caches the row
  for five seconds, so the check costs no query on most requests. A list of
  individual token ids would grow, and nobody knows which token leaked.
  People's sessions belong to the company's identity provider.
- **Rate limits are shared through Postgres**, which every multi-replica
  install already has, rather than adding Redis. A process leases a twentieth
  of the burst at a time and must spend it within a second, so busy callers
  cost one small query per 50 requests. The table is unlogged. If the database
  is unreachable, each process limits alone, so a database problem doesn't also
  lift or freeze the limits.
- A token this process has not yet seen accepted counts against the caller's
  IP. Keying on the raw token alone gave every made-up token a new allowance.
