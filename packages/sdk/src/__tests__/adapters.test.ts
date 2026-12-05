import { describe, expect, it, vi } from "vitest";
import { SonnevGate } from "../gate.js";
import {
  wrapOpenAIAgentTool,
  createOpenAIAgentGuardrail,
  wrapLangGraphTool,
  createClaudeCodeHook,
  runWithClaudeCodeHook,
} from "../adapters/index.js";
import { PolicyDeniedError } from "../errors.js";

describe("Framework Adapters (OpenAI Agents SDK, LangGraph, Claude Code)", () => {
  const TEST_KEY = "sg_test_sdk_key_12345678";

  describe("1. OpenAI Agents SDK Adapter", () => {
    it("should wrap an OpenAI Agent tool definition and enforce policy", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
        if ((url as string).includes("/result")) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        const body = JSON.parse(init?.body as string);
        if (body.params?.amount > 1000) {
          return new Response(
            JSON.stringify({
              id: "act_agent_deny",
              decision: "deny",
              reason: "Payments over 1000 are denied",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            id: "act_agent_allow",
            decision: "allow",
            reason: "Allowed",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });

      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://localhost:3000",
      });

      const rawTool = {
        name: "execute_transfer",
        description: "Executes a fund transfer",
        parameters: { type: "object", properties: { amount: { type: "number" } } },
        execute: vi.fn().mockImplementation(async (params: { amount: number }) => {
          return { transferred: params.amount };
        }),
      };

      const wrappedTool = wrapOpenAIAgentTool(gate, rawTool);

      // Allowed execution
      const allowedResult = await wrappedTool.execute({ amount: 500 });
      expect(allowedResult).toEqual({ transferred: 500 });
      expect(rawTool.execute).toHaveBeenCalledTimes(1);

      // Denied execution
      await expect(wrappedTool.execute({ amount: 5000 })).rejects.toThrow(PolicyDeniedError);
      expect(rawTool.execute).toHaveBeenCalledTimes(1); // Not called again!

      fetchSpy.mockRestore();
    });

    it("should provide an OpenAI Agent guardrail function", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
        return new Response(
          JSON.stringify({
            id: "act_guardrail_deny",
            decision: "deny",
            reason: "Guardrail blocked action",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });

      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://localhost:3000",
      });

      const guardrail = createOpenAIAgentGuardrail(gate);

      await expect(
        guardrail({
          toolName: "delete_account",
          args: { accountId: "acc_123" },
        })
      ).rejects.toThrow(PolicyDeniedError);

      fetchSpy.mockRestore();
    });
  });

  describe("2. LangGraph / LangChain Adapter", () => {
    it("should wrap LangGraph StructuredTool with .func and .invoke", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
        if ((url as string).includes("/result")) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            id: "act_langgraph_allow",
            decision: "allow",
            reason: "Allowed",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });

      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://localhost:3000",
      });

      const langGraphTool = {
        name: "sql_runner",
        description: "Executes SQL queries against read-only analytics DB",
        schema: { query: "string" },
        func: vi.fn().mockResolvedValue([{ count: 42 }]),
        invoke: vi.fn().mockResolvedValue([{ count: 42 }]),
      };

      const wrapped = wrapLangGraphTool(gate, langGraphTool);

      expect(wrapped.name).toBe("sql_runner");
      expect(wrapped.description).toBe(langGraphTool.description);
      expect(wrapped.schema).toEqual(langGraphTool.schema);

      const resFunc = await wrapped.func({ query: "SELECT 1" });
      expect(resFunc).toEqual([{ count: 42 }]);
      expect(langGraphTool.func).toHaveBeenCalled();

      const resInvoke = await wrapped.invoke({ query: "SELECT 2" });
      expect(resInvoke).toEqual([{ count: 42 }]);
      expect(langGraphTool.invoke).toHaveBeenCalled();

      fetchSpy.mockRestore();
    });
  });

  describe("3. Claude Code Hooks", () => {
    it("should intercept Claude Code tools with pre-tool hook", async () => {
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
        const body = JSON.parse(init?.body as string);
        if (body.tool === "Bash" && (body.params?.command as string).includes("rm -rf")) {
          return new Response(
            JSON.stringify({
              id: "act_claude_deny",
              decision: "deny",
              reason: "Destructive command rejected",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            id: "act_claude_allow",
            decision: "allow",
            reason: "Command permitted",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });

      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://localhost:3000",
      });

      const hook = createClaudeCodeHook(gate);

      // Safe command allowed
      const allowCheck = await hook({
        tool: "Bash",
        input: { command: "git status" },
      });
      expect(allowCheck.allow).toBe(true);
      expect(allowCheck.decision).toBe("allow");

      // Destructive command blocked
      const denyCheck = await hook({
        tool: "Bash",
        input: { command: "rm -rf /" },
      });
      expect(denyCheck.allow).toBe(false);
      expect(denyCheck.decision).toBe("deny");
      expect(denyCheck.reason).toContain("Destructive command rejected");

      fetchSpy.mockRestore();
    });

    it("should run tool and report outcomes using runWithClaudeCodeHook", async () => {
      let reportedResult: any;
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
        if ((url as string).includes("/result")) {
          reportedResult = JSON.parse(init?.body as string);
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            id: "act_claude_runner_01",
            decision: "allow",
            reason: "Allowed",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });

      const gate = new SonnevGate({
        apiKey: TEST_KEY,
        endpoint: "http://localhost:3000",
      });

      const toolFn = vi.fn().mockResolvedValue("Directory clean");

      const result = await runWithClaudeCodeHook(
        gate,
        {
          tool: "GlobTool",
          input: { pattern: "**/*.ts" },
        },
        toolFn
      );

      expect(result).toBe("Directory clean");
      expect(toolFn).toHaveBeenCalledTimes(1);
      expect(reportedResult.status).toBe("success");
      expect(reportedResult.output).toBe("Directory clean");

      fetchSpy.mockRestore();
    });
  });
});
