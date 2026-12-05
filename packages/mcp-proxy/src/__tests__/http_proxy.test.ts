import { describe, expect, it, afterAll, beforeAll, vi } from "vitest";
import http from "http";
import { startHttpProxy } from "../http-proxy.js";

describe("Inline HTTP Proxy Policy Enforcement (Round 3.1)", () => {
  let upstreamServer: http.Server;
  let mockGateServer: http.Server;
  let proxyServer: http.Server;

  const upstreamPort = 9881;
  const gatePort = 9882;
  const proxyPort = 9883;

  let upstreamCallCount = 0;
  let lastUpstreamRequestBody = "";
  let gateCheckHandler: (body: any) => { status: number; data: any };
  let gateActionStatusHandler: (id: string) => { status: number; data: any };

  beforeAll(async () => {
    // 1. Mock Upstream Server
    upstreamServer = http.createServer((req, res) => {
      upstreamCallCount++;
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        lastUpstreamRequestBody = Buffer.concat(chunks).toString("utf-8");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, processedBy: "upstream" }));
      });
    });

    await new Promise<void>((resolve) => {
      upstreamServer.listen(upstreamPort, "127.0.0.1", resolve);
    });

    // 2. Mock SONNEV Gate Server
    mockGateServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const bodyStr = Buffer.concat(chunks).toString("utf-8");
        const body = bodyStr ? JSON.parse(bodyStr) : {};

        if (req.url === "/api/v1/actions/check" && req.method === "POST") {
          const result = gateCheckHandler(body);
          res.writeHead(result.status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(result.data));
          return;
        }

        if (req.url?.startsWith("/api/v1/actions/") && req.method === "GET") {
          const id = req.url.split("/").pop() || "";
          const result = gateActionStatusHandler(id);
          res.writeHead(result.status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(result.data));
          return;
        }

        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => {
      mockGateServer.listen(gatePort, "127.0.0.1", resolve);
    });

    // 3. Start SONNEV HTTP Proxy under test
    proxyServer = startHttpProxy({
      port: proxyPort,
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      gateUrl: `http://127.0.0.1:${gatePort}`,
      host: "127.0.0.1",
      pollIntervalMs: 50,
      approvalTimeoutMs: 1500,
      mode: "fail-closed",
    });

    await new Promise<void>((resolve) => {
      if (proxyServer.listening) {
        resolve();
      } else {
        proxyServer.once("listening", resolve);
      }
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    await new Promise<void>((resolve) => mockGateServer.close(() => resolve()));
    await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
  });

  it("1. FORWARD ONLY ON ALLOW: calls /actions/check first and forwards to upstream when Gate decides allow", async () => {
    upstreamCallCount = 0;
    gateCheckHandler = (body) => {
      expect(body.tool).toBe("POST /api/payment");
      expect(body.params.amount).toBe(50);
      return {
        status: 200,
        data: {
          decision: "allow",
          reason: "Within standard limit",
          receipt: { signature: "ed25519_sig_test" },
        },
      };
    };

    const res = await fetch(`http://127.0.0.1:${proxyPort}/api/payment`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ amount: 50, recipient: "Alice" }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("x-sonnev-proxy")).toBe("inline-gate-v1");
    expect(res.headers.get("x-sonnev-gate-decision")).toBe("allow");
    expect(res.headers.get("x-sonnev-receipt")).toBe("ed25519_sig_test");

    const data = await res.json();
    expect(data.processedBy).toBe("upstream");
    expect(upstreamCallCount).toBe(1);
    expect(JSON.parse(lastUpstreamRequestBody)).toEqual({ amount: 50, recipient: "Alice" });
  });

  it("2. BLOCKED ON DENY: intercepts and returns 403 Forbidden without contacting upstream", async () => {
    upstreamCallCount = 0;
    gateCheckHandler = (body) => {
      expect(body.params.amount).toBe(50000);
      return {
        status: 200,
        data: {
          decision: "deny",
          reason: "Amount exceeds maximum hard ceiling of $10,000",
          matchedRule: { id: "rule_hard_cap", name: "Hard Transfer Ceiling" },
        },
      };
    };

    const res = await fetch(`http://127.0.0.1:${proxyPort}/api/payment`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ amount: 50000, recipient: "Unknown" }),
    });

    expect(res.status).toBe(403);
    expect(res.headers.get("x-sonnev-proxy")).toBe("inline-gate-v1");
    expect(res.headers.get("x-sonnev-gate-decision")).toBe("deny");

    const data = await res.json();
    expect(data.error).toBe("Forbidden");
    expect(data.decision).toBe("deny");
    expect(data.reason).toBe("Amount exceeds maximum hard ceiling of $10,000");
    expect(data.ruleId).toBe("rule_hard_cap");

    // CRITICAL: Upstream was NEVER called!
    expect(upstreamCallCount).toBe(0);
  });

  it("3. HELD ON REQUIRE_APPROVAL: holds connection, polls Gate, forwards to upstream once approved", async () => {
    upstreamCallCount = 0;
    let pollCount = 0;

    gateCheckHandler = () => {
      return {
        status: 200,
        data: {
          decision: "require_approval",
          actionId: "act_test_poll_approval",
          reason: "Payments over $1,000 require human verification",
        },
      };
    };

    gateActionStatusHandler = (id) => {
      expect(id).toBe("act_test_poll_approval");
      pollCount++;
      // Return pending for first 2 polls, then approved on 3rd poll
      if (pollCount < 3) {
        return { status: 200, data: { status: "pending" } };
      }
      return { status: 200, data: { status: "approved", decision: "allow" } };
    };

    const res = await fetch(`http://127.0.0.1:${proxyPort}/api/payment`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ amount: 2500, recipient: "Supplier Corp" }),
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("x-sonnev-proxy")).toBe("inline-gate-v1");
    expect(res.headers.get("x-sonnev-gate-decision")).toBe("approved");

    const data = await res.json();
    expect(data.processedBy).toBe("upstream");
    expect(upstreamCallCount).toBe(1);
    expect(pollCount).toBeGreaterThanOrEqual(3);
  });

  it("4. HELD ON REQUIRE_APPROVAL (REJECTED): holds connection, polls Gate, blocks with 403 on operator rejection", async () => {
    upstreamCallCount = 0;
    let pollCount = 0;

    gateCheckHandler = () => {
      return {
        status: 200,
        data: {
          decision: "require_approval",
          actionId: "act_test_poll_reject",
          reason: "Wire transfer requiring authorization",
        },
      };
    };

    gateActionStatusHandler = (id) => {
      pollCount++;
      if (pollCount < 2) {
        return { status: 200, data: { status: "pending" } };
      }
      return { status: 200, data: { status: "rejected" } };
    };

    const res = await fetch(`http://127.0.0.1:${proxyPort}/api/wire`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ amount: 9000 }),
    });

    expect(res.status).toBe(403);
    expect(res.headers.get("x-sonnev-proxy")).toBe("inline-gate-v1");
    expect(res.headers.get("x-sonnev-gate-decision")).toBe("rejected");

    const data = await res.json();
    expect(data.error).toBe("Forbidden");
    expect(data.reason).toBe("Action approval was rejected by operator.");

    // Upstream NEVER called
    expect(upstreamCallCount).toBe(0);
  });

  it("5. HELD ON REQUIRE_APPROVAL (TIMEOUT): returns 408 Request Timeout when operator does not decide in time", async () => {
    upstreamCallCount = 0;

    gateCheckHandler = () => {
      return {
        status: 200,
        data: {
          decision: "require_approval",
          actionId: "act_test_poll_timeout",
        },
      };
    };

    // Always returns pending until timeout
    gateActionStatusHandler = () => {
      return { status: 200, data: { status: "pending" } };
    };

    const res = await fetch(`http://127.0.0.1:${proxyPort}/api/slow-approval`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ transfer: "large" }),
    });

    expect(res.status).toBe(408);
    expect(res.headers.get("x-sonnev-proxy")).toBe("inline-gate-v1");
    expect(res.headers.get("x-sonnev-gate-decision")).toBe("timeout");

    const data = await res.json();
    expect(data.error).toBe("Request Timeout");
    expect(data.decision).toBe("require_approval");

    // Upstream NEVER called
    expect(upstreamCallCount).toBe(0);
  });

  it("6. FAIL-CLOSED ON UNREACHABLE GATE: blocks with 502/503 when Gate check fails or is down", async () => {
    upstreamCallCount = 0;

    // Gate check returns HTTP 500
    gateCheckHandler = () => {
      return { status: 500, data: { error: "Internal Database Error" } };
    };

    const res = await fetch(`http://127.0.0.1:${proxyPort}/api/test-failure`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ test: true }),
    });

    expect(res.status).toBe(502);
    const data = await res.json();
    expect(data.error).toBe("Bad Gateway");

    // Upstream NEVER called in fail-closed mode
    expect(upstreamCallCount).toBe(0);
  });
});
