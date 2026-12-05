# @sonnevhq/mcp-proxy

> **Model Context Protocol (MCP) and Inline HTTP Governance Proxy for Sonnev Gate.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`@sonnevhq/mcp-proxy` intercepts outbound tool execution requests between autonomous AI agents (such as Claude Desktop, Cursor, Cline, or custom HTTP agents) and upstream tools or services. It evaluates deterministic policies against the Sonnev Gate API, halts sensitive operations for human approval, and records all activity in an unbroken cryptographic audit chain.

---

## Installation

```bash
# Install globally for CLI access
npm install -g @sonnevhq/mcp-proxy
# or run directly with npx
npx @sonnevhq/mcp-proxy --help
```

---

## Modes

### 1. Transparent MCP Stdio Proxy

Intercepts JSON-RPC 2.0 `tools/call` requests over stdio before forwarding them to upstream MCP servers:

```bash
# Wrap an upstream MCP server
mcp-proxy --upstream "npx -y @modelcontextprotocol/server-postgres postgresql://localhost/mydb"

# Fail-closed enforcement (default)
mcp-proxy --fail-closed -- npx -y @modelcontextprotocol/server-filesystem /path/to/dir
```

#### Claude Desktop Configuration (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": [
        "@sonnevhq/mcp-proxy",
        "--upstream",
        "npx -y @modelcontextprotocol/server-postgres postgresql://localhost/mydb"
      ],
      "env": {
        "SONNEV_GATE_URL": "https://gate.sonnev.com",
        "SONNEV_GATE_API_KEY": "sg_your_agent_api_key"
      }
    }
  }
}
```

### 2. Inline HTTP Reverse Proxy

Runs a local reverse proxy that intercepts HTTP tool calls, blocking unauthorized requests, holding pending approvals, and forwarding allowed actions to upstream microservices:

```bash
sonnev-gate proxy --port 8080 --upstream http://localhost:3000
```

---

## Environment Variables

| Variable | Description |
|---|---|
| `SONNEV_GATE_URL` | Gate Gateway API URL (defaults to `https://gate.sonnev.com`) |
| `SONNEV_GATE_API_KEY` | Gate Agent API Key (`sg_...`) |
| `SONNEV_GATE_AGENT_ID` | Optional agent identifier string |

---

## License

Apache-2.0 © [SONNEV](https://sonnev.com)

