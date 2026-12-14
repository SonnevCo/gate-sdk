<p align="center">
  <a href="https://gate.sonnev.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
      <img alt="SONNEV Gate — Agents act. Gate decides." src="assets/hero-dark.svg" width="100%" />
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@sonnevhq/gate"><img src="https://img.shields.io/npm/v/@sonnevhq/gate?style=flat-square&label=npm%20%40sonnevhq%2Fgate&labelColor=181818&color=F9EAD6" alt="npm version" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-7FC8A0?style=flat-square&labelColor=181818" alt="License: Apache-2.0" /></a>
  <a href="https://gate.sonnev.com/docs"><img src="https://img.shields.io/badge/MCP-OAuth%202.1%20HTTP%20%2B%20Stdio-F5F1EA?style=flat-square&labelColor=181818" alt="MCP Support" /></a>
  <a href="https://lobehub.com/mcp/sonnev-gate-mcp"><img src="https://lobehub.com/badge/mcp/sonnev-gate-mcp" alt="LobeHub MCP Badge" /></a>
  <a href="https://glama.ai/mcp/servers/SonnevCo/gate-sdk"><img src="https://glama.ai/mcp/servers/SonnevCo/gate-sdk/badges/score.svg" alt="SONNEV Gate Glama MCP Server" /></a>
</p>

<p align="center">
  <a href="#30-second-quickstart">Quickstart</a> ·
  <a href="#pick-your-integration-path">Integration Paths</a> ·
  <a href="#packages">Packages</a> ·
  <a href="#mcp-capabilities">MCP Surface</a> ·
  <a href="#trust-security--cryptographic-invariants">Security</a> ·
  <a href="#more-by-sonnev">More by SONNEV</a>
</p>

---

**Agents act. Gate decides.**

Prompt guardrails inspect text probabilistically and fail the moment an injection lands. **[SONNEV Gate](https://gate.sonnev.com)** is the deterministic execution barrier, OAuth 2.1 Remote MCP gateway, human-in-the-loop approval plane, and tamper-evident Ed25519 + SHA-256 audit ledger that governs what autonomous AI agents are actually allowed to execute in production.

<p align="center">
  <img src="assets/flow-demo.svg" alt="Animated SONNEV Gate workflow: doctor scan, fail-closed human approval pause, and Ed25519 audit verification" width="100%" />
</p>

---

## 30-Second Quickstart

- **Interactive Sandbox (zero install):** [gate.sonnev.com/demo](https://gate.sonnev.com/demo)
- **Interactive Tutorial (Cursor-Guided Walkthrough):** [contact.sonnev.com/tutorials#gate](https://contact.sonnev.com/tutorials#gate)
- **Hosted Remote MCP Endpoint (Streamable HTTP):** `https://gate.sonnev.com/api/v1/mcp`
- **Scan your agent repo for ungoverned tools & leaked API keys:**

```bash
npx -y @sonnevhq/gate doctor
```

---

## Pick Your Integration Path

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

Wrap any payment, SQL, email, or cloud tool in a fail-closed execution barrier:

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

export const safeTransfer = gate.wrap(
  "transfer_funds",
  async (params: { amount: number; to: string }) => {
    // Only executes if Gate policy allows or an authenticated human operator approves
    return { transferred: params.amount, to: params.to };
  }
);
```

### 4. Embeddable User OAuth Consent (`@sonnevhq/gate-connect`)

Let end users grant scoped, revocable app access to your agents in one modal:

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

| Package | Responsibility | npm |
| :--- | :--- | :--- |
| [`@sonnevhq/core`](./packages/core) | Deterministic policy engine, parameter schemas, redaction, Ed25519 receipts, and SHA-256 audit chain | [![npm](https://img.shields.io/npm/v/@sonnevhq/core?style=flat-square&labelColor=181818&color=F9EAD6)](https://www.npmjs.com/package/@sonnevhq/core) |
| [`@sonnevhq/gate`](./packages/sdk) | TypeScript SDK, LangChain / OpenAI / Anthropic / Vercel AI adapters, and `gate doctor` CLI | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate?style=flat-square&labelColor=181818&color=F9EAD6)](https://www.npmjs.com/package/@sonnevhq/gate) |
| [`@sonnevhq/mcp-proxy`](./packages/mcp-proxy) | Stdio MCP proxy and inline HTTP governance reverse proxy (`sonnev-gate proxy`) | [![npm](https://img.shields.io/npm/v/@sonnevhq/mcp-proxy?style=flat-square&labelColor=181818&color=F9EAD6)](https://www.npmjs.com/package/@sonnevhq/mcp-proxy) |
| [`@sonnevhq/gate-connect`](./packages/gate-connect) | Embeddable hosted OAuth consent SDK & `<sonnev-gate-connect>` Web Component (React, Vue, Svelte, HTML) | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate-connect?style=flat-square&labelColor=181818&color=F9EAD6)](https://www.npmjs.com/package/@sonnevhq/gate-connect) |

---

## MCP Capabilities

| Surface | Details |
| :--- | :--- |
| **Tools (4)** | `list_connections`, `get_agent_access`, `find_available_actions`, `execute_action` |
| **Resources (2)** | `gate://providers`, `gate://access-summary` |
| **Prompts (2)** | `plan_governed_action`, `audit_agent_access` |
| **Built-In + Custom Apps** | 9 built-in providers (Gmail, Google Calendar, Google Drive, Slack, GitHub, Linear, Notion, Stripe, HubSpot) + Custom REST APIs, OpenAPI 3.0/3.1 JSON imports, and Custom Remote MCP servers |
| **Policy Templates** | 18 reusable templates + 6 one-click baseline profiles (`personal`, `startup`, `finance`, `engineering`, `support`, `enterprise`) |

---

## Trust, Security & Cryptographic Invariants

- **Fail-Closed Execution Boundary**: Network partitions, policy errors, quota trips, or expired approvals reject execution fail-closed before touching upstream APIs.
- **OAuth 2.1 Security Invariants**: RFC 9728 (`/.well-known/oauth-protected-resource`), RFC 8414 (`/.well-known/oauth-authorization-server`, PKCE `S256`), and RFC 7591 Dynamic Client Registration. Header-only `Authorization: Bearer` authentication; query-string tokens are strictly rejected (`400`).
- **AES-256-GCM Credential Vault**: Upstream OAuth tokens and API keys are encrypted at rest with tenant/connection AAD binding and never exposed to agents, prompts, or audit logs.
- **SSRF & Schema-Hash Pinning**: Custom REST/OpenAPI/MCP apps enforce HTTPS-only SSRF blocking (blocking private IPs, cloud metadata, DNS rebinding, and redirects) and SHA-256 schema-hash pinning against tool rug-pulls.
- **Tamper-Evident Evidence**: Every decision appends to a sequential SHA-256 hash-chained audit ledger and issues offline-verifiable Ed25519 receipts (`https://gate.sonnev.com/.well-known/sonnev-gate-keys.json`).

---

## MCP Directories & Online Inspector

- **Glama MCP Server Listing:** [glama.ai/mcp/servers/SonnevCo/gate-sdk](https://glama.ai/mcp/servers/SonnevCo/gate-sdk) — browse SONNEV Gate's MCP surface, check its quality score, or inspect it online with [MCP Inspector](https://glama.ai/mcp/inspector).
- **LobeHub MCP Marketplace:** [lobehub.com/mcp/sonnev-gate-mcp](https://lobehub.com/mcp/sonnev-gate-mcp)
- **Official MCP Registry:** `io.github.SonnevCo/gate-sdk`

---

## Documentation & Links

- **Product & Console:** [gate.sonnev.com](https://gate.sonnev.com)
- **Developer Docs:** [gate.sonnev.com/docs](https://gate.sonnev.com/docs)
- **Interactive Tutorial:** [contact.sonnev.com/tutorials#gate](https://contact.sonnev.com/tutorials#gate)
- **Extended Docs, FAQ & Legal:** [contact.sonnev.com/docs/gate](https://contact.sonnev.com/docs/gate) · [Privacy](https://contact.sonnev.com/legal/privacy#gate) · [Terms](https://contact.sonnev.com/legal/terms#gate)
- **LobeHub Marketplace:** [lobehub.com/mcp/sonnev-gate-mcp](https://lobehub.com/mcp/sonnev-gate-mcp)
- **AI / LLM Spec:** [gate.sonnev.com/llms.txt](https://gate.sonnev.com/llms.txt) · [gate.sonnev.com/llms-full.txt](https://gate.sonnev.com/llms-full.txt)
- **Architecture:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)

---

## More by SONNEV

| Product | Description | Link |
| :--- | :--- | :--- |
| **ZREA** | Zero-bloat reverse-engineering engine — 5-tool MCP (`2,154 B`), universal `SKILL.md`, SQLite cache & clean-room parity verifier (MIT OSS) | [zrea.sonnev.com](https://zrea.sonnev.com) · [GitHub](https://github.com/SonnevCo/zrea) |
| **Nodal** | Universal AI capability registry, CLI (`@sonnevhq/nodal`), and MCP gateway indexing 1,663+ verified skills & MCPs | [nodal.sonnev.com](https://nodal.sonnev.com) · [GitHub](https://github.com/SonnevCo/nodal-cli) |
| **Ghostwriter** | Strategic communication & negotiation engine with voice calibration and human-in-the-loop sending | [ghostwriter.sonnev.com](https://ghostwriter.sonnev.com) |
| **Messiah** | Personal AI assistant on Telegram (`@usemessiah_bot`) and mobile with 1,000+ OAuth apps and one-tap Approve/Deny gates | [messiah.sonnev.com](https://messiah.sonnev.com) |
| **ScaleWithMotion** | High-retention video production studio & AI Shorts repurposing pipeline | [scalewithmotion.sonnev.com](https://scalewithmotion.sonnev.com) |
| **Campwork** | Curated university student freelance marketplace with milestone escrow | [campwork.site](https://campwork.site) |

---

<p align="center">
  Built and maintained by <a href="https://sonnev.com"><strong>SONNEV</strong></a> (<a href="https://github.com/SonnevCo">@SonnevCo</a> · <a href="https://x.com/sonnevhq">@sonnevhq</a>) · Maintainer: <a href="https://github.com/some1-ops">@some1-ops</a><br/>
  <sub>Apache-2.0 License © SONNEV</sub>
</p>
