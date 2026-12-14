#!/usr/bin/env node

import { spawn } from "child_process";
import { SonnevGate } from "@sonnevhq/gate";
import { McpGateProxy } from "./proxy.js";
import { startHttpProxy } from "./http-proxy.js";
import { GateMcpStdioServer } from "./server.js";

function printHelp() {
  console.log("SONNEV Gate Governance & Proxy CLI");
  console.log("");
  console.log("Usage:");
  console.log("  mcp-proxy [mcp|serve]          Run standalone SONNEV Gate stdio MCP server (default when no upstream is given)");
  console.log("  mcp-proxy [--fail-open|--fail-closed] --upstream \"<command> [args...]\"");
  console.log("  mcp-proxy [--fail-open|--fail-closed] -- <command> [args...]");
  console.log("  sonnev-mcp-proxy [--fail-open|--fail-closed] --upstream \"<command> [args...]\"");
  console.log("  sonnev-gate proxy --port <port> --upstream <url>");
  console.log("");
  console.log("Commands:");
  console.log("  mcp, serve                     Run standalone stdio MCP governance server (offline policy/redaction/receipts + optional remote Control Plane).");
  console.log("  proxy                          Run an inline HTTP reverse proxy forwarding to upstream.");
  console.log("");
  console.log("Options:");
  console.log("  --upstream <cmd|url>           Upstream command or URL to wrap and govern.");
  console.log("  --port <port>                  Local port for HTTP reverse proxy (default: 8080).");
  console.log("  --gate-url <url>               Gate Gateway API URL (or SONNEV_GATE_URL).");
  console.log("  --api-key <key>                Gate Agent API Key (or SONNEV_GATE_API_KEY).");
  console.log("  --agent-id <id>                Agent identifier (or SONNEV_GATE_AGENT_ID).");
  console.log("  --fail-open                    Fail open if Gate gateway is unreachable.");
  console.log("  --fail-closed                  Fail closed if Gate gateway is unreachable (default).");
  console.log("  -h, --help                     Show this help message.");
}

function parseArgs(args: string[]) {
  if (args.includes("--help") || args.includes("-h") || args[0] === "help") {
    printHelp();
    process.exit(0);
  }

  // Check if first arg is 'proxy' command (sonnev-gate proxy --port 8080 --upstream http://localhost:3000)
  if (args[0] === "proxy") {
    let port = 8080;
    let upstream = "http://localhost:3000";
    let gateUrl: string | undefined = process.env.SONNEV_GATE_URL;
    let apiKey: string | undefined = process.env.SONNEV_GATE_API_KEY;
    let agentId: string | undefined = process.env.SONNEV_GATE_AGENT_ID;
    let mode: "fail-closed" | "fail-open" = "fail-closed";

    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--port" && i + 1 < args.length) {
        port = parseInt(args[i + 1]!, 10) || 8080;
        i++;
      } else if (args[i] === "--upstream" && i + 1 < args.length) {
        upstream = args[i + 1]!;
        i++;
      } else if (args[i] === "--gate-url" && i + 1 < args.length) {
        gateUrl = args[i + 1]!;
        i++;
      } else if (args[i] === "--api-key" && i + 1 < args.length) {
        apiKey = args[i + 1]!;
        i++;
      } else if (args[i] === "--agent-id" && i + 1 < args.length) {
        agentId = args[i + 1]!;
        i++;
      } else if (args[i] === "--fail-open") {
        mode = "fail-open";
      } else if (args[i] === "--fail-closed") {
        mode = "fail-closed";
      }
    }

    return { type: "http-proxy" as const, port, upstream, gateUrl, apiKey, agentId, mode };
  }

  let mode: "fail-closed" | "fail-open" = "fail-closed";
  let upstreamArgs: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--fail-open") {
      mode = "fail-open";
    } else if (arg === "--fail-closed") {
      mode = "fail-closed";
    } else if (arg === "--upstream" && i + 1 < args.length) {
      const rest = args.slice(i + 1);
      // If a single quoted string was passed, split by spaces
      if (rest.length === 1 && rest[0]!.includes(" ")) {
        upstreamArgs = rest[0]!.split(/\s+/).filter(Boolean);
      } else {
        upstreamArgs = rest;
      }
      break;
    } else if (arg === "--") {
      upstreamArgs = args.slice(i + 1);
      break;
    }
  }

  return { type: "mcp-proxy" as const, mode, upstreamArgs };
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));

  if (parsed.type === "http-proxy") {
    startHttpProxy({
      port: parsed.port,
      upstreamUrl: parsed.upstream,
      gateUrl: parsed.gateUrl,
      apiKey: parsed.apiKey,
      agentId: parsed.agentId,
      mode: parsed.mode,
    });
    return;
  }

  const { mode, upstreamArgs } = parsed;

  if (upstreamArgs.length === 0) {
    new GateMcpStdioServer({
      input: process.stdin,
      output: process.stdout,
    });
    return;
  }

  const [cmd, ...args] = upstreamArgs;

  const gate = new SonnevGate({
    apiKey: process.env.SONNEV_GATE_API_KEY,
    endpoint: process.env.SONNEV_GATE_URL,
  });

  const child = spawn(cmd!, args, {
    stdio: ["pipe", "pipe", "inherit"],
    shell: process.platform === "win32",
  });

  child.on("error", (err) => {
    console.error(`[SONNEV McpProxy] Failed to spawn upstream '${cmd}':`, err.message);
    process.exit(1);
  });

  child.on("exit", (code) => {
    process.exit(code ?? 0);
  });

  new McpGateProxy({
    gate,
    clientIn: process.stdin,
    clientOut: process.stdout,
    upstreamIn: child.stdin!,
    upstreamOut: child.stdout!,
    mode,
  });
}

main().catch((err) => {
  console.error("[SONNEV McpProxy] Fatal error:", err);
  process.exit(1);
});
