import { describe, expect, it, vi } from "vitest";
import { SonnevGate } from "../gate.js";
import {
  ApprovalRejectedError,
  ApprovalTimeoutError,
  GateUnreachableError,
  PolicyDeniedError,
  VerificationFailedError,
} from "../errors.js";
import {
  wrapAnthropicTool,
  wrapOpenAITool,
  wrapVercelAITool,
} from "../adapters/index.js";

describe("SONNEV Gate SDK (@sonnevhq/gate)", () => {
  const TEST_KEY = "sg_test_sdk_key_12345678";

  describe("Fail-Closed Behavior", () => {
    it("MUST fail closed when gateway is completely unreachable (toolFn never executed)", async () => {
      // Mock fetch throwing network error
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockRejectedValue(
        new Error("ECONNREFUSED 127.0.0.1:9999")
      );

      const toolFn = vi.fn().mockResolvedValue({ success: true });
      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://127.0.0.1:9999",
      });

      const wrappedTool = gate.wrap(toolFn, { tool: "send_payment" });

      await expect(wrappedTool({ amount: 100 })).rejects.toThrow(
        GateUnreachableError
      );

      // CRITICAL SECURITY ASSERTION: Under no circumstances may toolFn execute
      expect(toolFn).not.toHaveBeenCalled();
      fetchSpy.mockRestore();
    });

    it("MUST fail closed when gateway returns HTTP 500 error", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response("Internal Server Error", { status: 500 })
      );

      const toolFn = vi.fn().mockResolvedValue({ transferred: true });
      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://localhost:3000",
      });

      const wrappedTool = gate.wrap(toolFn, { tool: "send_payment" });

      await expect(wrappedTool({ amount: 200 })).rejects.toThrow(
        GateUnreachableError
      );
      expect(toolFn).not.toHaveBeenCalled();
      fetchSpy.mockRestore();
    });
  });

  describe("Policy Enforcement (Allow & Deny)", () => {
    it("executes tool function and reports result when policy returns allow", async () => {
      const mockCheckResponse = {
        id: "act_test_allow_1",
        decision: "allow",
        reason: "Payment under threshold",
        matchedRule: { id: "rule_low", name: "Low value", priority: 1, reason: "Allowed" },
      };

      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url: any) => {
        if (url.toString().includes("/api/v1/actions/check")) {
          return new Response(JSON.stringify(mockCheckResponse), { status: 200 });
        }
        if (url.toString().includes("/result")) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response("Not found", { status: 404 });
      });

      const toolFn = vi.fn().mockResolvedValue({ txId: "txn_001" });
      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, { tool: "send_payment" });

      const result = await wrapped({ amount: 150 });
      expect(result).toEqual({ txId: "txn_001" });
      expect(toolFn).toHaveBeenCalledWith({ amount: 150 });

      fetchSpy.mockRestore();
    });

    it("blocks execution and throws PolicyDeniedError when policy returns deny", async () => {
      const mockCheckResponse = {
        id: "act_test_deny_1",
        decision: "deny",
        reason: "Deletion strictly prohibited by policy",
        matchedRule: { id: "rule_deny", name: "Deny delete", priority: 1, reason: "Prohibited" },
      };

      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(JSON.stringify(mockCheckResponse), { status: 200 })
      );

      const toolFn = vi.fn();
      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, { tool: "send_payment" });

      await expect(wrapped({ action_type: "delete" })).rejects.toThrow(
        PolicyDeniedError
      );
      expect(toolFn).not.toHaveBeenCalled();
      fetchSpy.mockRestore();
    });
  });

  describe("Human Approval Polling & Resolution", () => {
    it("waits on approval and resumes execution when approved", async () => {
      let pollCount = 0;
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url: any) => {
        if (url.toString().includes("/api/v1/actions/check")) {
          return new Response(
            JSON.stringify({
              id: "act_pending_1",
              decision: "pending_approval",
              reason: "Amount > $500 requires approval",
              approvalId: "appr_123",
            }),
            { status: 200 }
          );
        }
        if (url.toString().includes("/api/v1/actions/act_pending_1/result")) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        if (url.toString().includes("/api/v1/actions/act_pending_1")) {
          pollCount++;
          if (pollCount === 1) {
            // first poll: still pending
            return new Response(
              JSON.stringify({
                id: "act_pending_1",
                status: "pending",
                decision: "pending_approval",
              }),
              { status: 200 }
            );
          }
          // second poll: approved by human operator
          return new Response(
            JSON.stringify({
              id: "act_pending_1",
              status: "approved",
              decision: "allow",
            }),
            { status: 200 }
          );
        }
        return new Response("Not found", { status: 404 });
      });

      const toolFn = vi.fn().mockResolvedValue({ wireId: "wire_999" });
      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, {
        tool: "send_payment",
        pollIntervalMs: 20, // fast polling for tests
      });

      const result = await wrapped({ amount: 1500 });
      expect(result).toEqual({ wireId: "wire_999" });
      expect(toolFn).toHaveBeenCalledTimes(1);
      expect(pollCount).toBeGreaterThanOrEqual(2);

      fetchSpy.mockRestore();
    });

    it("throws ApprovalRejectedError when rejected by human", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url: any) => {
        if (url.toString().includes("/check")) {
          return new Response(
            JSON.stringify({
              id: "act_pending_2",
              decision: "pending_approval",
              reason: "Requires signoff",
            }),
            { status: 200 }
          );
        }
        if (url.toString().includes("/api/v1/actions/act_pending_2")) {
          return new Response(
            JSON.stringify({
              id: "act_pending_2",
              status: "rejected",
              decision: "deny",
              reason: "Rejected by CFO: unverified vendor",
            }),
            { status: 200 }
          );
        }
        return new Response("{}", { status: 200 });
      });

      const toolFn = vi.fn();
      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, {
        tool: "send_payment",
        pollIntervalMs: 10,
      });

      await expect(wrapped({ amount: 2000 })).rejects.toThrow(
        ApprovalRejectedError
      );
      expect(toolFn).not.toHaveBeenCalled();
      fetchSpy.mockRestore();
    });
  });

  describe("Failure Detection (Verify & Recover Hooks)", () => {
    it("marks action failed_verification and throws when verify hook fails", async () => {
      let reportedResult: any = null;

      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url: any, opts: any) => {
        if (url.toString().includes("/check")) {
          return new Response(
            JSON.stringify({ id: "act_verify_1", decision: "allow", reason: "Auto-allowed" }),
            { status: 200 }
          );
        }
        if (url.toString().includes("/result")) {
          reportedResult = JSON.parse(opts.body);
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response("{}", { status: 200 });
      });

      // Tool returned missing payment ID
      const toolFn = vi.fn().mockResolvedValue({ status: "failed_at_bank" });
      const gate = new SonnevGate({ apiKey: TEST_KEY });

      const wrapped = gate.wrap(toolFn, {
        tool: "send_payment",
        verify: (res: any) => {
          return {
            valid: !!res.paymentId,
            reason: "Bank transaction failed to produce a confirmation paymentId",
          };
        },
      });

      await expect(wrapped({ amount: 100 })).rejects.toThrow(
        VerificationFailedError
      );

      expect(reportedResult?.status).toBe("failed_verification");
      expect(reportedResult?.error).toContain("confirmation paymentId");

      fetchSpy.mockRestore();
    });

    it("triggers recover hook when execution fails", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(
          JSON.stringify({ id: "act_rec_1", decision: "allow", reason: "Allowed" }),
          { status: 200 }
        )
      );

      const toolFn = vi.fn().mockRejectedValue(new Error("Network timeout to bank"));
      const recoverFn = vi.fn().mockResolvedValue({ recovered: true, fallbackBatchId: "fb_123" });

      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, {
        tool: "send_payment",
        recover: recoverFn,
      });

      const outcome = await wrapped({ amount: 50 });
      expect(outcome).toEqual({ recovered: true, fallbackBatchId: "fb_123" });
      expect(recoverFn).toHaveBeenCalled();

      fetchSpy.mockRestore();
    });
  });

  describe("Adapters", () => {
    it("wraps Vercel AI SDK tool definition cleanly", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(
          JSON.stringify({ id: "act_ai_1", decision: "allow", reason: "Allowed" }),
          { status: 200 }
        )
      );

      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const originalTool = {
        description: "Reconcile accounts",
        parameters: {},
        execute: vi.fn().mockResolvedValue({ reconciled: true }),
      };

      const wrappedTool = wrapVercelAITool(gate, originalTool, {
        tool: "reconcile",
      });

      const result = await wrappedTool.execute({ accountId: "acc_001" });
      expect(result).toEqual({ reconciled: true });
      expect(originalTool.execute).toHaveBeenCalled();

      fetchSpy.mockRestore();
    });

    it("wraps OpenAI tool definition cleanly", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(
          JSON.stringify({ id: "act_oai_1", decision: "allow", reason: "Allowed" }),
          { status: 200 }
        )
      );

      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const openAiDef = {
        type: "function" as const,
        function: {
          name: "send_payment",
          description: "Sends a payment",
          parameters: {},
        },
      };

      const executeFn = vi.fn().mockResolvedValue({ success: true });
      const wrapped = wrapOpenAITool(gate, openAiDef, executeFn);

      const result = await wrapped.execute({ amount: 100 });
      expect(result).toEqual({ success: true });
      expect(executeFn).toHaveBeenCalled();

      fetchSpy.mockRestore();
    });

    it("wraps Anthropic tool definition cleanly", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(
          JSON.stringify({ id: "act_ant_1", decision: "allow", reason: "Allowed" }),
          { status: 200 }
        )
      );

      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const anthropicDef = {
        name: "prepare_payment",
        description: "Prepares payment batch",
        input_schema: {},
      };

      const executeFn = vi.fn().mockResolvedValue({ batchPrepared: true });
      const wrapped = wrapAnthropicTool(gate, anthropicDef, executeFn);

      const result = await wrapped.execute({ vendor: "Acme" });
      expect(result).toEqual({ batchPrepared: true });
      expect(executeFn).toHaveBeenCalled();

      fetchSpy.mockRestore();
    });
  });

  describe("Security Pass 2: SDK wrap() Hardening & Transient Retry", () => {
    it("MUST validate response shape with Zod and NEVER execute tool on malformed gateway response", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(
          JSON.stringify({ randomField: 123, invalid: true }), // Missing required id, decision, etc.
          { status: 200 }
        )
      );

      const toolFn = vi.fn().mockResolvedValue({ executed: true });
      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, { tool: "transfer_funds" });

      await expect(wrapped({ amount: 5000 })).rejects.toThrow();
      expect(toolFn).not.toHaveBeenCalled();

      fetchSpy.mockRestore();
    });

    it("MUST execute ONLY when decision is 'allow' or status is 'approved' (never on arbitrary/unrecognized decision)", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
        new Response(
          JSON.stringify({ id: "act_fake_1", decision: "bypassed_unknown", reason: "sneaky" }),
          { status: 200 }
        )
      );

      const toolFn = vi.fn().mockResolvedValue({ executed: true });
      const gate = new SonnevGate({ apiKey: TEST_KEY });
      const wrapped = gate.wrap(toolFn, { tool: "transfer_funds" });

      await expect(wrapped({ amount: 5000 })).rejects.toThrow();
      expect(toolFn).not.toHaveBeenCalled();

      fetchSpy.mockRestore();
    });

    it("retries transient network/500 errors while polling approvals until approved", async () => {
      let callCount = 0;
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url: any) => {
        const urlStr = url.toString();
        if (urlStr.includes("/api/v1/actions/check")) {
          return new Response(
            JSON.stringify({ id: "act_poll_retry_1", decision: "pending_approval", reason: "Requires review" }),
            { status: 200 }
          );
        }
        if (urlStr.includes("/api/v1/actions/act_poll_retry_1/result")) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        if (urlStr.includes("/api/v1/actions/act_poll_retry_1")) {
          callCount++;
          // Fail the first 2 polling attempts with transient 500 errors
          if (callCount <= 2) {
            return new Response("Gateway 502 Bad Gateway", { status: 502 });
          }
          // Third attempt succeeds with approved
          return new Response(
            JSON.stringify({
              id: "act_poll_retry_1",
              status: "approved",
              decision: "allow",
              tool: "transfer_funds",
            }),
            { status: 200 }
          );
        }
        return new Response("Not found", { status: 404 });
      });

      const toolFn = vi.fn().mockResolvedValue({ transferred: true });
      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        pollIntervalMs: 50,
        approvalTimeoutMs: 3000,
      });

      const wrapped = gate.wrap(toolFn, { tool: "transfer_funds" });
      const res = await wrapped({ amount: 1000 });

      expect(res).toEqual({ transferred: true });
      expect(toolFn).toHaveBeenCalled();
      expect(callCount).toBeGreaterThanOrEqual(3);

      fetchSpy.mockRestore();
    });
  });
});
