import { describe, expect, it } from "vitest";
import { EventEmitter } from "events";
import {
  calculateEventHash,
  createSignedReceipt,
  generateReceiptKeyPair,
  GENESIS_HASH,
  type AuditEventRecord,
} from "@sonnevhq/core";
import {
  GATE_MCP_PROMPTS,
  GATE_MCP_RESOURCES,
  GATE_MCP_TOOLS,
  GateMcpStdioServer,
} from "../server.js";

class MockStream extends EventEmitter {
  public written: string[] = [];
  write(chunk: string | Buffer): boolean {
    this.written.push(chunk.toString());
    return true;
  }
}

describe("GateMcpStdioServer (@sonnevhq/mcp-proxy standalone MCP)", () => {
  function createServer(opts?: { apiKey?: string; gateUrl?: string }) {
    const input = new MockStream();
    const output = new MockStream();
    const server = new GateMcpStdioServer({
      input: input as any,
      output: output as any,
      apiKey: opts?.apiKey,
      gateUrl: opts?.gateUrl,
    });
    return { server, input, output };
  }

  it("handles initialize, tools/list, prompts/list, and resources/list with full TDQS coverage", async () => {
    const { server } = createServer();

    const init = await server.handleRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });
    expect(init?.result?.serverInfo?.name).toBe("sonnev-gate-mcp");
    expect(init?.result?.capabilities?.tools).toBeDefined();
    expect(init?.result?.capabilities?.prompts).toBeDefined();
    expect(init?.result?.capabilities?.resources).toBeDefined();
    expect(init?.result?.instructions).toContain("SONNEV Gate");

    const toolsRes = await server.handleRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    expect(toolsRes?.result?.tools).toHaveLength(GATE_MCP_TOOLS.length);
    for (const tool of GATE_MCP_TOOLS) {
      expect(tool.description.length).toBeGreaterThan(80);
      expect(tool.annotations).toBeDefined();
      for (const [k, v] of Object.entries(tool.inputSchema.properties)) {
        expect((v as { description?: string }).description, `${tool.name}.${k}`).toBeTruthy();
      }
    }

    const promptsRes = await server.handleRequest({ jsonrpc: "2.0", id: 3, method: "prompts/list" });
    expect(promptsRes?.result?.prompts).toHaveLength(GATE_MCP_PROMPTS.length);

    const resourcesRes = await server.handleRequest({ jsonrpc: "2.0", id: 4, method: "resources/list" });
    expect(resourcesRes?.result?.resources).toHaveLength(GATE_MCP_RESOURCES.length);
  });

  it("evaluates deterministic YAML/JSON policies offline (allow, require_approval, default-deny)", async () => {
    const { server } = createServer();
    const policyYaml = `
id: pol_payments
name: Payment Guardrail
version: "1.0.0"
tool: send_payment
sensitiveParams:
  - card_number
rules:
  - id: r_allow
    name: Allow small
    priority: 10
    effect: allow
    reason: Under $100 autonomous cap
    conditions:
      - field: amount
        operator: "<="
        value: 100
  - id: r_approve
    name: Require approval
    priority: 20
    effect: require_approval
    reason: Requires human approval
    conditions:
      - field: amount
        operator: "<="
        value: 5000
`;

    const allowRes = await server.handleRequest({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "evaluate_policy",
        arguments: {
          policy: policyYaml,
          tool: "send_payment",
          params: { amount: 45, card_number: "4111-1111" },
        },
      },
    });
    const allowPayload = JSON.parse(allowRes!.result.content[0].text);
    expect(allowPayload.decision).toBe("allow");
    expect(allowPayload.redactedParams.card_number).toBe("[REDACTED]");

    const denyRes = await server.handleRequest({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "evaluate_policy",
        arguments: {
          policy: policyYaml,
          tool: "send_payment",
          params: { amount: 9999 },
        },
      },
    });
    const denyPayload = JSON.parse(denyRes!.result.content[0].text);
    expect(denyPayload.decision).toBe("deny");
  });

  it("redacts sensitive parameters and default secret patterns locally", async () => {
    const { server } = createServer();
    const res = await server.handleRequest({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "redact_parameters",
        arguments: {
          params: { user: "alex", api_key: "sk_live_secret", nested: { ssn: "123-45-6789" } },
          sensitivePaths: ["nested.ssn"],
        },
      },
    });
    const payload = JSON.parse(res!.result.content[0].text);
    expect(payload.redactedParams.user).toBe("alex");
    expect(payload.redactedParams.api_key).toBe("[REDACTED]");
    expect(payload.redactedParams.nested.ssn).toBe("[REDACTED]");
  });

  it("verifies valid and tampered Ed25519 receipts offline", async () => {
    const { server } = createServer();
    const { publicKey, privateKey } = generateReceiptKeyPair();
    const receipt = createSignedReceipt(
      {
        version: "1",
        receiptId: "rcpt_001",
        actionRequestId: "act_001",
        orgId: "org_1",
        agentId: "agent_1",
        tool: "send_payment",
        paramHash: "abc123",
        decision: "allow",
        reason: "Matched rule",
        timestamp: "2026-12-14T00:00:00.000Z",
      },
      privateKey,
      publicKey
    );

    const validRes = await server.handleRequest({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: {
        name: "verify_receipt",
        arguments: { receiptJson: JSON.stringify(receipt), expectedPublicKey: publicKey },
      },
    });
    expect(JSON.parse(validRes!.result.content[0].text).valid).toBe(true);

    const tampered = { ...receipt, decision: "deny" as const };
    const invalidRes = await server.handleRequest({
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: {
        name: "verify_receipt",
        arguments: { receiptJson: JSON.stringify(tampered) },
      },
    });
    expect(JSON.parse(invalidRes!.result.content[0].text).valid).toBe(false);
  });

  it("verifies SHA-256 audit chains offline and fails closed on check_remote_action without API key", async () => {
    const { server } = createServer({ apiKey: "" });
    const baseEvent: Omit<AuditEventRecord, "hash"> = {
      prevEventHash: GENESIS_HASH,
      eventId: "evt_1",
      orgId: "org_1",
      agentId: "agent_1",
      tool: "send_payment",
      timestamp: "2026-12-14T00:00:00.000Z",
      decision: "allow",
      reason: "Policy matched",
      params: { amount: 25 },
    };
    const event1: AuditEventRecord = {
      ...baseEvent,
      hash: calculateEventHash(baseEvent),
    };

    const chainRes = await server.handleRequest({
      jsonrpc: "2.0",
      id: 15,
      method: "tools/call",
      params: { name: "verify_audit_chain", arguments: { events: [event1] } },
    });
    expect(JSON.parse(chainRes!.result.content[0].text).isValid).toBe(true);

    const prevKey = process.env.SONNEV_GATE_API_KEY;
    delete process.env.SONNEV_GATE_API_KEY;
    try {
      const noKeyServer = createServer();
      const remoteRes = await noKeyServer.server.handleRequest({
        jsonrpc: "2.0",
        id: 16,
        method: "tools/call",
        params: { name: "check_remote_action", arguments: { tool: "send_payment", params: { amount: 50 } } },
      });
      expect(remoteRes?.result?.isError).toBe(true);
      expect(remoteRes?.result?.content?.[0]?.text).toContain("Fail-closed");
    } finally {
      if (prevKey !== undefined) process.env.SONNEV_GATE_API_KEY = prevKey;
    }
  });
});
