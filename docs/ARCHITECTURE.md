# SONNEV Gate — AI Agent Control Plane Architecture

## Six Core Capabilities

1. **Gate Core (`@sonnevhq/core`, `lib/policy`)**: Deterministic rule evaluation, parameter schema validation, budget ceilings, shadow/enforce modes, Ed25519 receipts, and advisory-locked SHA-256 hash-chained audit ledger.
2. **Gate Connect (`lib/vault/credentials.ts`, `lib/providers/`, `api/v1/connections/*`, `/connect`, `@sonnevhq/gate-connect`)**:
   - Universal application connection registry supporting 9 initial providers (`gmail`, `google_calendar`, `google_drive`, `slack`, `github`, `linear`, `notion`, `stripe`, `hubspot`) and multiple accounts per provider.
   - AES-256-GCM envelope encryption (`GATEWAY_VAULT_MASTER_KEY`, fail-closed in production) bound to tenant/connection AAD (`orgId:connectionId:provider`).
   - OAuth2 PKCE S256 + single-use state store (`oauth_states`) for CSRF and replay protection.
   - Hosted Connect consent experience (`/connect`) and embeddable developer SDK (`@sonnevhq/gate-connect`) supporting Vanilla JS, Web Components (`<sonnev-gate-connect>`), React, Vue, and Svelte. Third-party apps receive scoped grants, never raw OAuth/API credentials.
3. **Gate Control (`lib/control/permissions.ts`, `api/v1/grants`, `api/v1/org-policies`)**:
   - Stable agent identity metadata (`agentType`, `clientPlatform`, `connectionMethod`, `project`, `environment`) bound to cryptographic API key hashes and Ed25519 public keys.
   - 5 granular permission levels per agent/connection (`FULL_ACCESS`, `READ_WRITE`, `READ_ONLY`, `CUSTOM_ACTIONS`, `NO_ACCESS`) evaluated against explicit action classifications (`READ` | `WRITE` | `DELETE`).
   - Deterministic inheritance: explicit denials always win; organization/project ceilings cannot be overridden by lower-level grants; revocations increment `grantVersion` immediately.
4. **Gate Gateway (`lib/gateway/executor.ts`, `api/v1/gateway/execute`, `lib/mcp/gateway.ts`)**:
   - Single server-side execution boundary shared by MCP, CLI, SDK, HTTP Proxy, API, and Relay.
   - Hosted MCP exposes `list_connections`, `get_agent_access`, `find_available_actions`, and `execute_action` alongside backward-compatible preset tools.
   - Credentials are decrypted strictly inside the server boundary after authorization succeeds and scrubbed from all responses/logs/errors via `scrubCredentials()`.
5. **Gate Relay (`api/v1/relay`, `api/v1/relay/ingest/[provider]`)**:
   - Signed webhook ingestion (`GATE_RELAY_WEBHOOK_SECRET`, fail-closed in production), idempotent deduplication (`relay_deliveries`), retry/dead-letter tracking, and mandatory routing through `executeGovernedAppAction`.
6. **Gate Evidence & Nodal Discovery (`api/v1/audit/*`, `lib/nodal/client.ts`, `api/v1/nodal/discover`)**:
   - Tamper-evident audit ledger + Nodal capability discovery (`nodal.sonnev.com/.well-known/agent-skills/index.json`). Nodal discovers capabilities (`gateGovernanceRequired: true, authorizationGranted: false`); Gate governs execution.
