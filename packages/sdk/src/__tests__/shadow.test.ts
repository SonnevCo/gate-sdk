import { describe, expect, it, vi } from "vitest";
import { SonnevGate } from "../gate.js";

describe("SDK Shadow Mode", () => {
  const TEST_KEY = process.env.TEST_GATE_API_KEY || "sg_test_sdk_key_12345678";

  it("should NOT send shadowMode in header or body and should handle server shadow response", async () => {
    let capturedBody: any;
    let capturedHeaders: any;

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      capturedHeaders = init?.headers;
      capturedBody = JSON.parse(init?.body as string);
      return new Response(
        JSON.stringify({
          id: "act_shadow_123",
          decision: "allow",
          shadowMode: true,
          shadowDecision: "deny",
          reason: "[Shadow Mode] DENY bypassed for observation: policy denied",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const gate = new SonnevGate({
      apiKey: TEST_KEY,
      endpoint: "http://localhost:3000",
    });

    const res = await gate.checkAction({
      tool: "delete_database",
      params: { database: "prod" },
    });

    expect(capturedHeaders["X-Shadow-Mode"]).toBeUndefined();
    expect(capturedBody.shadowMode).toBeUndefined();
    expect(res.decision).toBe("allow");
    expect(res.shadowMode).toBe(true);
    expect(res.shadowDecision).toBe("deny");

    fetchSpy.mockRestore();
  });

  it("should execute wrapped tool without blocking when gateway responds in server-side shadow mode", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      if ((url as string).includes("/result")) {
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          id: "act_shadow_456",
          decision: "allow",
          shadowMode: true,
          shadowDecision: "deny",
          reason: "[Shadow Mode] DENY bypassed for observation",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const toolFn = vi.fn().mockResolvedValue({ executed: true });
    const gate = new SonnevGate({
      apiKey: TEST_KEY,
      endpoint: "http://localhost:3000",
    });

    const wrapped = gate.wrap(toolFn, {
      tool: "risky_operation",
    });

    const result = await wrapped({ force: true });
    expect(result).toEqual({ executed: true });
    expect(toolFn).toHaveBeenCalledTimes(1);

    fetchSpy.mockRestore();
  });
});
