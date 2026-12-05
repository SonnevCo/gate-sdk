import { describe, expect, it, vi } from "vitest";
import { SonnevGate } from "@sonnevhq/gate";
import { McpGateProxy, type JsonRpcMessage } from "../proxy.js";
import { EventEmitter } from "events";

class MockStream extends EventEmitter {
  public written: string[] = [];
  write(chunk: string | Buffer): boolean {
    this.written.push(chunk.toString());
    return true;
  }
}

describe("MCP Gate Proxy (@sonnevhq/mcp-proxy)", () => {
  const TEST_KEY = "sg_test_sdk_key_12345678";

  function createTestProxy(options?: {
    mode?: "fail-closed" | "fail-open";
    shadowMode?: boolean;
  }) {
    const gate = new SonnevGate({
      apiKey: TEST_KEY,
      endpoint: "http://localhost:3000",
      shadowMode: options?.shadowMode,
    });

    const clientIn = new MockStream();
    const clientOut = new MockStream();
    const upstreamIn = new MockStream();
    const upstreamOut = new MockStream();

    const proxy = new McpGateProxy({
      gate,
      clientIn: clientIn as any,
      clientOut: clientOut as any,
      upstreamIn: upstreamIn as any,
      upstreamOut: upstreamOut as any,
      mode: options?.mode ?? "fail-closed",
      shadowMode: options?.shadowMode ?? false,
    });

    return { proxy, gate, clientIn, clientOut, upstreamIn, upstreamOut };
  }

  it("should transparently forward non-tool messages (e.g. initialize, tools/list)", async () => {
    const { clientIn, upstreamIn } = createTestProxy();

    const initMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" },
    });

    clientIn.emit("data", Buffer.from(initMsg + "\n"));

    expect(upstreamIn.written.length).toBe(1);
    expect(JSON.parse(upstreamIn.written[0]!)).toEqual(JSON.parse(initMsg));
  });

  it("should intercept tools/call and block when policy denies (upstream never called)", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "act_mcp_deny",
          decision: "deny",
          reason: "File deletion is strictly forbidden",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const { clientIn, clientOut, upstreamIn } = createTestProxy();

    const callMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: {
        name: "delete_file",
        arguments: { path: "/etc/passwd" },
      },
    });

    clientIn.emit("data", Buffer.from(callMsg + "\n"));

    // Wait for microtask queue
    await new Promise((resolve) => setTimeout(resolve, 50));

    // CRITICAL SECURITY ASSERTION: Upstream must NEVER receive the denied call
    expect(upstreamIn.written.length).toBe(0);

    // Client must receive error response from Gate
    expect(clientOut.written.length).toBe(1);
    const clientResponse = JSON.parse(clientOut.written[0]!);
    expect(clientResponse.id).toBe(42);
    expect(clientResponse.result.isError).toBe(true);
    expect(clientResponse.result.content[0].text).toContain("File deletion is strictly forbidden");

    fetchSpy.mockRestore();
  });

  it("should forward tools/call to upstream when policy allows, and report outcome", async () => {
    let reportedResult: any = null;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      if ((url as string).includes("/result")) {
        reportedResult = JSON.parse(init?.body as string);
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          id: "act_mcp_allow",
          decision: "allow",
          reason: "Allowed read",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const { clientIn, clientOut, upstreamIn, upstreamOut } = createTestProxy();

    const callMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: {
        name: "read_file",
        arguments: { path: "/workspace/README.md" },
      },
    });

    clientIn.emit("data", Buffer.from(callMsg + "\n"));
    await new Promise((resolve) => setTimeout(resolve, 50));

    // Forwarded to upstream
    expect(upstreamIn.written.length).toBe(1);
    expect(JSON.parse(upstreamIn.written[0]!)).toEqual(JSON.parse(callMsg));

    // Simulate upstream replying with file content
    const upstreamReply = JSON.stringify({
      jsonrpc: "2.0",
      id: 99,
      result: {
        content: [{ type: "text", text: "# Hello World" }],
      },
    });
    upstreamOut.emit("data", Buffer.from(upstreamReply + "\n"));
    await new Promise((resolve) => setTimeout(resolve, 50));

    // Client receives response
    expect(clientOut.written.length).toBe(1);
    expect(JSON.parse(clientOut.written[0]!)).toEqual(JSON.parse(upstreamReply));

    // Gate received result telemetry
    expect(reportedResult).toBeDefined();
    expect(reportedResult.status).toBe("success");

    fetchSpy.mockRestore();
  });

  it("should fail closed by default when gateway is unreachable", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockRejectedValue(
      new Error("Gateway unreachable")
    );

    const { clientIn, clientOut, upstreamIn } = createTestProxy({ mode: "fail-closed" });

    const callMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 101,
      method: "tools/call",
      params: { name: "drop_table", arguments: {} },
    });

    clientIn.emit("data", Buffer.from(callMsg + "\n"));
    await new Promise((resolve) => setTimeout(resolve, 50));

    // Upstream NEVER called
    expect(upstreamIn.written.length).toBe(0);

    // Client received fail-closed error
    expect(clientOut.written.length).toBe(1);
    const clientResponse = JSON.parse(clientOut.written[0]!);
    expect(clientResponse.result.isError).toBe(true);
    expect(clientResponse.result.content[0].text).toContain("fail-closed");

    fetchSpy.mockRestore();
  });

  it("should fail open when mode is fail-open and gateway is unreachable", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockRejectedValue(
      new Error("Gateway unreachable")
    );

    const { clientIn, upstreamIn } = createTestProxy({ mode: "fail-open" });

    const callMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 102,
      method: "tools/call",
      params: { name: "list_files", arguments: {} },
    });

    clientIn.emit("data", Buffer.from(callMsg + "\n"));
    await new Promise((resolve) => setTimeout(resolve, 50));

    // Forwarded to upstream despite gateway error
    expect(upstreamIn.written.length).toBe(1);
    expect(JSON.parse(upstreamIn.written[0]!)).toEqual(JSON.parse(callMsg));

    fetchSpy.mockRestore();
  });

  it("should forward call to upstream in shadow mode even if policy would deny", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "act_mcp_shadow",
          decision: "allow",
          shadowMode: true,
          shadowDecision: "deny",
          reason: "[Shadow Mode] DENY bypassed for observation",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const { clientIn, upstreamIn } = createTestProxy({});

    const callMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 103,
      method: "tools/call",
      params: { name: "risky_tool", arguments: {} },
    });

    clientIn.emit("data", Buffer.from(callMsg + "\n"));
    await new Promise((resolve) => setTimeout(resolve, 50));

    // Forwarded to upstream because shadow mode observes without blocking!
    expect(upstreamIn.written.length).toBe(1);
    expect(JSON.parse(upstreamIn.written[0]!)).toEqual(JSON.parse(callMsg));

    fetchSpy.mockRestore();
  });
});
