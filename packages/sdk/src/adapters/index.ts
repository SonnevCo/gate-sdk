import type { SonnevGate } from "../gate.js";
import type { WrapOptions } from "../types.js";
import { PolicyDeniedError } from "../errors.js";
import type { SignedReceipt } from "@sonnevhq/core";

/**
 * Adapter for Vercel AI SDK tool definitions (ai/tool).
 * Wraps the execute function with policy enforcement.
 */
export function wrapVercelAITool<TParams, TResult, TToolDef extends { execute?: (params: TParams) => Promise<TResult> }>(
  gate: SonnevGate,
  toolDef: TToolDef,
  options: Omit<WrapOptions<TParams, TResult>, "tool"> & { tool?: string }
): TToolDef {
  if (!toolDef.execute) {
    return toolDef;
  }

  const toolName = options.tool || "vercel_ai_tool";
  const wrappedExecute = gate.wrap(toolDef.execute, {
    ...options,
    tool: toolName,
  });

  return {
    ...toolDef,
    execute: wrappedExecute,
  };
}

/**
 * Adapter for OpenAI Function Calling tool format.
 */
export interface OpenAIToolDefinition {
  type: "function";
  function: {
    name: string;
    description?: string;
    parameters?: Record<string, unknown>;
  };
}

export function wrapOpenAITool<TParams = any, TResult = any>(
  gate: SonnevGate,
  toolDef: OpenAIToolDefinition,
  executeFn: (params: TParams) => Promise<TResult> | TResult,
  options?: Omit<WrapOptions<TParams, TResult>, "tool">
): OpenAIToolDefinition & { execute: (params: TParams) => Promise<TResult> } {
  const wrapped = gate.wrap(executeFn, {
    ...options,
    tool: toolDef.function.name,
  });

  return {
    ...toolDef,
    execute: wrapped,
  };
}

/**
 * Adapter for Anthropic Claude tool use format.
 */
export interface AnthropicToolDefinition {
  name: string;
  description?: string;
  input_schema?: Record<string, unknown>;
}

export function wrapAnthropicTool<TParams = any, TResult = any>(
  gate: SonnevGate,
  toolDef: AnthropicToolDefinition,
  executeFn: (params: TParams) => Promise<TResult> | TResult,
  options?: Omit<WrapOptions<TParams, TResult>, "tool">
): AnthropicToolDefinition & { execute: (params: TParams) => Promise<TResult> } {
  const wrapped = gate.wrap(executeFn, {
    ...options,
    tool: toolDef.name,
  });

  return {
    ...toolDef,
    execute: wrapped,
  };
}

/**
 * Adapter for OpenAI Agents SDK (Swarm / Agents API) tool definition format.
 */
export interface OpenAIAgentToolDefinition<TParams = any, TResult = any> {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
  execute?: (params: TParams, context?: any) => Promise<TResult> | TResult;
  fn?: (params: TParams, context?: any) => Promise<TResult> | TResult;
  [key: string]: unknown;
}

export function wrapOpenAIAgentTool<
  TParams = any,
  TResult = any,
  TDef extends OpenAIAgentToolDefinition<TParams, TResult> = any
>(
  gate: SonnevGate,
  toolDef: TDef,
  options?: Omit<WrapOptions<TParams, TResult>, "tool"> & { tool?: string }
): TDef {
  const toolName = options?.tool || toolDef.name;
  const fnToWrap = toolDef.execute || toolDef.fn;
  if (!fnToWrap) {
    return toolDef;
  }

  const wrapped = gate.wrap(fnToWrap, {
    ...options,
    tool: toolName,
  });

  return {
    ...toolDef,
    ...(toolDef.execute ? { execute: wrapped } : {}),
    ...(toolDef.fn ? { fn: wrapped } : {}),
  };
}

/**
 * Pre-execution guardrail for OpenAI Agents SDK.
 */
export function createOpenAIAgentGuardrail(
  gate: SonnevGate
) {
  return async (context: { toolName: string; args: Record<string, unknown> }) => {
    const check = await gate.checkAction({
      tool: context.toolName,
      params: context.args,
    });

    if (check.decision === "deny" && !check.shadowMode) {
      throw new PolicyDeniedError(check.reason, check.id, check.matchedRule);
    }

    return check;
  };
}

/**
 * Adapter for LangGraph / LangChain JS StructuredTool format.
 */
export interface LangGraphToolDefinition<TParams = any, TResult = any> {
  name: string;
  description: string;
  schema?: unknown;
  args_schema?: unknown;
  func?: (params: TParams, ...args: any[]) => Promise<TResult> | TResult;
  invoke?: (input: TParams, config?: any) => Promise<TResult> | TResult;
  _call?: (params: TParams, ...args: any[]) => Promise<TResult> | TResult;
  [key: string]: unknown;
}

export function wrapLangGraphTool<
  TParams = any,
  TResult = any,
  TTool extends LangGraphToolDefinition<TParams, TResult> = any
>(
  gate: SonnevGate,
  tool: TTool,
  options?: Omit<WrapOptions<TParams, TResult>, "tool"> & { tool?: string }
): TTool {
  const toolName = options?.tool || tool.name;
  const wrappedFunc = tool.func
    ? gate.wrap(tool.func, { ...options, tool: toolName })
    : undefined;
  const wrappedInvoke = tool.invoke
    ? gate.wrap(tool.invoke, { ...options, tool: toolName })
    : undefined;
  const wrappedCall = tool._call
    ? gate.wrap(tool._call, { ...options, tool: toolName })
    : undefined;

  return {
    ...tool,
    ...(wrappedFunc ? { func: wrappedFunc } : {}),
    ...(wrappedInvoke ? { invoke: wrappedInvoke } : {}),
    ...(wrappedCall ? { _call: wrappedCall } : {}),
  };
}

/**
 * Claude Code (Anthropic CLI) Tool Execution Interceptor Hook.
 */
export interface ClaudeCodeToolInput {
  tool: string;
  input: Record<string, unknown>;
  context?: Record<string, unknown>;
}

export interface ClaudeCodeHookResult {
  decision: "allow" | "deny" | "pending_approval";
  allow: boolean;
  reason?: string;
  actionId?: string;
  receipt?: SignedReceipt;
}

export function createClaudeCodeHook(
  gate: SonnevGate,
  options?: { approvalTimeoutMs?: number }
) {
  return async (toolCall: ClaudeCodeToolInput): Promise<ClaudeCodeHookResult> => {
    const check = await gate.checkAction({
      tool: toolCall.tool,
      params: toolCall.input,
    });

    if (check.decision === "pending_approval" && !check.shadowMode) {
      try {
        const approved = await gate.waitForApproval(check.id, {
          timeoutMs: options?.approvalTimeoutMs,
        });
        return {
          decision: "allow",
          allow: true,
          actionId: check.id,
          reason: approved.reason,
          receipt: check.receipt,
        };
      } catch (err: any) {
        return {
          decision: "deny",
          allow: false,
          actionId: check.id,
          reason: err.message,
          receipt: check.receipt,
        };
      }
    }

    const isAllow = check.decision === "allow" || check.shadowMode === true;
    return {
      decision: check.decision,
      allow: isAllow,
      reason: check.reason,
      actionId: check.id,
      receipt: check.receipt,
    };
  };
}

/**
 * Executes a tool wrapped with the Claude Code governance hook and automatically
 * reports outcome telemetry to SONNEV Gate.
 */
export async function runWithClaudeCodeHook<TResult = any>(
  gate: SonnevGate,
  toolCall: ClaudeCodeToolInput,
  toolFn: (input: Record<string, unknown>) => Promise<TResult> | TResult,
  options?: { approvalTimeoutMs?: number }
): Promise<TResult> {
  const hook = createClaudeCodeHook(gate, options);
  const check = await hook(toolCall);

  if (!check.allow) {
    throw new PolicyDeniedError(
      check.reason || `Tool ${toolCall.tool} denied by SONNEV Gate`,
      check.actionId || "act_claude_denied"
    );
  }

  const startTime = Date.now();
  try {
    const result = await toolFn(toolCall.input);
    if (check.actionId) {
      await gate.reportResult(check.actionId, {
        status: "success",
        output: result,
        durationMs: Date.now() - startTime,
      });
    }
    return result;
  } catch (err: any) {
    if (check.actionId) {
      await gate.reportResult(check.actionId, {
        status: "failure",
        error: err.message || String(err),
        durationMs: Date.now() - startTime,
      });
    }
    throw err;
  }
}
