# SONNEV Gate — Open-Source SDKs & Proxies

**Agents act. Gate decides.**

Official open-source packages for **[SONNEV Gate](https://gate.sonnev.com)** — the deterministic execution barrier, granular permission control plane, human approval queue, and tamper-evident audit ledger for autonomous AI agents.

## Packages

| Package | Description | npm |
| --- | --- | --- |
| [`@sonnevhq/core`](./packages/core) | Deterministic policy engine, parameter schemas, redaction, Ed25519 receipts, and SHA-256 audit chain | [![npm](https://img.shields.io/npm/v/@sonnevhq/core)](https://www.npmjs.com/package/@sonnevhq/core) |
| [`@sonnevhq/gate`](./packages/sdk) | TypeScript SDK, LangChain / OpenAI / Anthropic / Vercel AI adapters, and `gate doctor` CLI | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate)](https://www.npmjs.com/package/@sonnevhq/gate) |
| [`@sonnevhq/mcp-proxy`](./packages/mcp-proxy) | Stdio MCP proxy and inline HTTP governance reverse proxy (`sonnev-gate proxy`) | [![npm](https://img.shields.io/npm/v/@sonnevhq/mcp-proxy)](https://www.npmjs.com/package/@sonnevhq/mcp-proxy) |
| [`@sonnevhq/gate-connect`](./packages/gate-connect) | Embeddable hosted OAuth consent SDK & `<sonnev-gate-connect>` Web Component (React, Vue, Svelte, HTML) | [![npm](https://img.shields.io/npm/v/@sonnevhq/gate-connect)](https://www.npmjs.com/package/@sonnevhq/gate-connect) |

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
- **Architecture:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **Roadmap:** https://gate.sonnev.com/roadmap
- **Issues & Feature Requests:** https://github.com/SonnevCo/gate-sdk/issues

## Contributing

Bug reports, feature requests, provider adapter proposals, and pull requests are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

Apache-2.0 © SONNEV
