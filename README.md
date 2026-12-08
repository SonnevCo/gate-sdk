# SONNEV Gate — Universal Agent Control Plane SDKs & Proxies

[![MCP Badge](https://lobehub.com/badge/mcp/sonnev-gate-mcp)](https://lobehub.com/mcp/sonnev-gate-mcp)

**Agents act. Gate decides.**

Official open-source packages for **[SONNEV Gate](https://gate.sonnev.com)** — the universal control plane for autonomous AI agents. Connect 16+ agent platforms via OAuth 2.1 Remote MCP, govern built-in and custom REST/OpenAPI/MCP apps behind a fail-closed policy boundary, require human sign-off on sensitive actions, and produce verifiable Ed25519 cryptographic receipts.

## Packages

| Package | Description | npm |
| --- | --- | --- |
| [`@sonnevhq/core`](./packages/core) | Deterministic policy engine, parameter schemas, redaction, Ed25519 receipts, and SHA-256 audit chain | [![npm](https://img.shields.io/npm/v/@sonnevhq/core)](https://www.npmjs.com/package/@sonnevhq/core) |
| [`@sonnevhq/gate`](./packages/sdk) | TypeScript SDK, LangChain / OpenAI / Anthropic / Vercel AI adapters, and `gate doctor` CLI | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate)](https://www.npmjs.com/package/@sonnevhq/gate) |
| [`@sonnevhq/mcp-proxy`](./packages/mcp-proxy) | Stdio MCP proxy and inline HTTP governance reverse proxy (`sonnev-gate proxy`) | [![npm](https://img.shields.io/npm/v/@sonnevhq/mcp-proxy)](https://www.npmjs.com/package/@sonnevhq/mcp-proxy) |
| [`@sonnevhq/gate-connect`](./packages/gate-connect) | Embeddable hosted OAuth consent SDK & `<sonnev-gate-connect>` Web Component (React, Vue, Svelte, HTML) | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate-connect)](https://www.npmjs.com/package/@sonnevhq/gate-connect) |

## Universal Control Plane Capabilities

- **OAuth 2.1 Streamable HTTP Remote MCP**: `POST https://gate.sonnev.com/api/v1/mcp` with RFC 9728 (`/.well-known/oauth-protected-resource`), RFC 8414 (`/.well-known/oauth-authorization-server`, PKCE `S256`), and RFC 7591 Dynamic Client Registration (`POST /api/v1/mcp/oauth/register`). Header-only `Authorization: Bearer` authentication; tokens in URL query strings are strictly rejected (`400`).
- **16+ Agent Platforms + Custom**: Guided installation & authenticated handshake (`POST /api/v1/agents/handshake`) for ChatGPT, OpenAI Codex, Claude, Claude Code, Claude Cowork, Hermes Agent, Cursor, Gemini, OpenCode, Windsurf, custom SONNEV bots, Telegram bots, Generic MCP, Generic API, and Custom Agents (ChatGPT Dots and Meta Muse Code are separated as experimental).
- **Centralized Vault & Custom Applications**: 9 built-in providers (Gmail, Calendar, Drive, Slack, GitHub, Linear, Notion, Stripe, HubSpot) plus Custom REST APIs, OpenAPI 3.0/3.1 JSON imports, and Custom Remote MCP servers (`POST /api/v1/custom-apps`) protected by HTTPS-only SSRF blocking, AES-256-GCM Vault encryption, and SHA-256 schema-hash pinning.
- **18 Policy Templates & 6 Baseline Profiles**: One-click activation (`POST /api/v1/policies/templates`) for `personal`, `startup`, `finance`, `engineering`, `support`, and `enterprise` guardrails.
- **Human Approvals & Cryptographic Evidence**: Interactive approvals with parameter snapshot (`paramHash`) integrity, single-use replay prevention, SHA-256 hash-chained audit logs, and offline-verifiable Ed25519 receipts (`/.well-known/sonnev-gate-keys.json`).

## Quick Start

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
  // Only runs if Gate policy allows or a human operator approves
  return { transferred: params.amount, to: params.to };
});
```

## Gate Connect (Embeddable Authorization)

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

## Documentation & Links

- **Product & Console:** https://gate.sonnev.com
- **Developer Docs:** https://gate.sonnev.com/docs
- **Extended Docs & FAQ:** https://contact.sonnev.com/docs/gate
- **AI / LLM Spec:** https://gate.sonnev.com/llms.txt & https://gate.sonnev.com/llms-full.txt
- **Architecture:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **Roadmap:** https://gate.sonnev.com/roadmap
- **Issues & Feature Requests:** https://github.com/SonnevCo/gate-sdk/issues

## Contributing

Bug reports, feature requests, provider adapter proposals, and pull requests are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

Apache-2.0 © SONNEV
