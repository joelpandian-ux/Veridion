# ADR 004: Authentication and roles

Status: accepted (2026-12-16); token signing changed by ADR 010

## Decision
- Every API call carries a bearer token, except `/healthz`, `/oauth/token` and
  the Slack webhook (which is verified by Slack's request signature). The
  token, not the request body or a header, fixes the caller's **tenant** and
  **roles**.
- **People** sign in to the console with the company's own identity provider
  (OpenID Connect, authorization code + PKCE). The API verifies the IdP's
  access token against its JWKS. Each trusted issuer is configured with exactly
  one tenant, and IdP groups map to UECP roles through an explicit `role_map`;
  unmapped groups grant nothing. Only asymmetric algorithms are accepted for
  IdP tokens, which blocks HS256 key-confusion forgeries.
- **Machines** (AI agents, CRM webhooks, ERP user-exits, RPA bots) use OAuth2
  client credentials. Tenant admins create clients; the secret is shown once
  and stored only as a PBKDF2-SHA256 hash. UECP issues HS256 tokens signed
  with `UECP_AUTH_SECRET` (1 hour). Asymmetric signing and key rotation come
  with the control-plane / edge split (Phase 5).
- **Roles**: `viewer`, `auditor`, `approver`, `approval_admin`, `policy_admin`,
  `agent`, `admin`. `agent` is the only role that can submit transactions for
  evaluation, and `admin` deliberately cannot, so a human admin account can't be
  used as an agent by mistake.
- **Approvals** record the signed-in identity. An `approver` can decide only
  tickets routed to their email; `approval_admin` can decide any ticket. Slack
  clicks are authorised by membership of the routed channel.
- A **dev login** (`UECP_DEV_LOGIN=true`) issues tokens without a password for
  local development and demos. It is off by default and logs a warning.
