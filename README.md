<div align="center">
  <h1>SONNEV Gate — Universal Agent Control Plane SDKs &amp; MCP</h1>
  <p><strong>Agents act. Gate decides.</strong></p>
  <p>Official open-source SDKs, OAuth 2.1 Remote MCP gateway, stdio MCP proxy, and embeddable authorization toolkit for <a href="https://gate.sonnev.com">SONNEV Gate</a> by <a href="https://sonnev.com">Sonnev</a>.</p>

  <p>
    <a href="https://www.npmjs.com/package/@sonnevhq/gate"><img src="https://img.shields.io/npm/v/@sonnevhq/gate?color=0A0B0D&label=npm" alt="npm version" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <a href="https://gate.sonnev.com/docs"><img src="https://img.shields.io/badge/MCP-OAuth%202.1%20Streamable%20HTTP%20%2B%20Stdio-brightgreen" alt="MCP Support" /></a>
    <a href="https://lobehub.com/mcp/sonnev-gate-mcp"><img src="https://lobehub.com/badge/mcp/sonnev-gate-mcp" alt="MCP Badge" /></a>
  </p>
</div>

---

## Try It Right Now

- **Interactive Sandbox (no install required):** https://gate.sonnev.com/demo
- **Hosted Remote MCP Endpoint (Streamable HTTP):** `https://gate.sonnev.com/api/v1/mcp`
- **Scan your agent repo for ungoverned tools & leaked keys:**
  ```bash
  npx -y @sonnevhq/gate doctor
  ```

---

## Pick Your Path

### 1. Remote Streamable HTTP MCP (Claude, ChatGPT, Cursor, Windsurf, LobeHub)

Connect directly to Gate's OAuth 2.1 Streamable HTTP MCP endpoint with header-only Bearer auth:

```json
{
  "mcpServers": {
    "sonnev-gate": {
      "url": "https://gate.sonnev.com/api/v1/mcp",
      "transport": "streamable-http",
      "headers": {
        "Authorization": "Bearer ${SONNEV_GATE_TOKEN}"
      }
    }
  }
}
```

### 2. Local Stdio MCP Proxy (`@sonnevhq/mcp-proxy`)

For desktop MCP hosts that require stdio transport:

```json
{
  "mcpServers": {
    "sonnev-gate": {
      "command": "npx",
      "args": ["-y", "@sonnevhq/mcp-proxy", "--gate-url", "https://gate.sonnev.com"],
      "env": {
        "SONNEV_GATE_API_KEY": "${SONNEV_GATE_API_KEY}"
      }
    }
  }
}
```

### 3. TypeScript SDK (`@sonnevhq/gate`)

```bash
pnpm add @sonnevhq/gate
```

```ts
import { SonnevGate } from "@sonnevhq/gate";

const gate = new SonnevGate({
  gatewayUrl: "https://gate.sonnev.com",
  apiKey: process.env.SONNEV_GATE_API_KEY!,
  mode: "fail-closed",
});

const safeTransfer = gate.wrap("transfer_funds", async (params: { amount: number; to: string }) => {
  // Only executes if Gate policy allows or an authenticated human operator approves
  return { transferred: params.amount, to: params.to };
});
```

### 4. Embeddable User OAuth Consent (`@sonnevhq/gate-connect`)

```bash
pnpm add @sonnevhq/gate-connect
```

```ts
import { openGateConnect } from "@sonnevhq/gate-connect";

await openGateConnect({
  clientId: "your_connect_client_id",
  redirectUri: "https://yourapp.com/gate/callback",
  requestedApps: [
    { provider: "gmail", permissionLevel: "READ_ONLY", reason: "Summarize inbox" },
    { provider: "github", permissionLevel: "READ_WRITE", reason: "Create pull requests" },
  ],
});
```

---

## Packages

| Package | Description | npm |
| --- | --- | --- |
| [`@sonnevhq/core`](./packages/core) | Deterministic policy engine, parameter schemas, redaction, Ed25519 receipts, and SHA-256 audit chain | [![npm](https://img.shields.io/npm/v/@sonnevhq/core)](https://www.npmjs.com/package/@sonnevhq/core) |
| [`@sonnevhq/gate`](./packages/sdk) | TypeScript SDK, LangChain / OpenAI / Anthropic / Vercel AI adapters, and `gate doctor` CLI | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate)](https://www.npmjs.com/package/@sonnevhq/gate) |
| [`@sonnevhq/mcp-proxy`](./packages/mcp-proxy) | Stdio MCP proxy and inline HTTP governance reverse proxy (`sonnev-gate proxy`) | [![npm](https://img.shields.io/npm/v/@sonnevhq/mcp-proxy)](https://www.npmjs.com/package/@sonnevhq/mcp-proxy) |
| [`@sonnevhq/gate-connect`](./packages/gate-connect) | Embeddable hosted OAuth consent SDK & `<sonnev-gate-connect>` Web Component (React, Vue, Svelte, HTML) | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate-connect)](https://www.npmjs.com/package/@sonnevhq/gate-connect) |

---

## MCP Capabilities

- **Tools (4):** `list_connections`, `get_agent_access`, `find_available_actions`, `execute_action`
- **Resources (2):** `gate://providers`, `gate://access-summary`
- **Prompts (2):** `plan_governed_action`, `audit_agent_access`
- **Supported Apps:** 9 built-in providers (Gmail, Google Calendar, Google Drive, Slack, GitHub, Linear, Notion, Stripe, HubSpot) + Custom REST APIs, OpenAPI 3.0/3.1 JSON imports, and Custom Remote MCP servers.
- **Policy Templates:** 18 reusable templates and 6 one-click baseline profiles (`personal`, `startup`, `finance`, `engineering`, `support`, `enterprise`).

---

## Trust, Security & Privacy

- **Fail-Closed Execution Boundary:** Timeouts, policy errors, quota trips, or unverified approvals reject actions fail-closed before touching upstream APIs.
- **OAuth 2.1 Security Invariants:** RFC 9728 (`/.well-known/oauth-protected-resource`), RFC 8414 (`/.well-known/oauth-authorization-server`, PKCE `S256`), and RFC 7591 Dynamic Client Registration. Header-only `Authorization: Bearer` authentication; tokens in URL query strings are strictly rejected (`400`).
- **AES-256-GCM Credential Vault:** Upstream OAuth tokens and API keys are encrypted at rest with tenant/connection AAD binding and never exposed to agents, prompts, or audit logs.
- **SSRF & Schema-Hash Pinning:** Custom REST/OpenAPI/MCP apps enforce HTTPS-only SSRF blocking (blocking private IPs, cloud metadata, DNS rebinding, and redirects) and SHA-256 schema-hash pinning against tool rug-pulls.
- **Tamper-Evident Evidence:** Every decision writes to a sequential SHA-256 hash-chained audit ledger and issues offline-verifiable Ed25519 receipts (`https://gate.sonnev.com/.well-known/sonnev-gate-keys.json`).

---

## Documentation & Links

- **Product & Console:** https://gate.sonnev.com
- **Developer Docs:** https://gate.sonnev.com/docs
- **Extended Docs & FAQ:** https://contact.sonnev.com/docs/gate
- **LobeHub Marketplace:** https://lobehub.com/mcp/sonnev-gate-mcp
- **AI / LLM Spec:** https://gate.sonnev.com/llms.txt & https://gate.sonnev.com/llms-full.txt
- **Architecture:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **Issues & Feature Requests:** https://github.com/SonnevCo/gate-sdk/issues

## License

Apache-2.0 © SONNEV
