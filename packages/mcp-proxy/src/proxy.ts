import type { Readable, Writable } from "stream";
import { SonnevGate, type CheckActionResponse } from "@sonnevhq/gate";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number;
  method: string;
  params?: Record<string, any>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id?: string | number;
  result?: any;
  error?: {
    code: number;
    message: string;
    data?: any;
  };
}

export type JsonRpcMessage = JsonRpcRequest | JsonRpcResponse;

export interface McpGateProxyOptions {
  gate: SonnevGate;
  clientIn: Readable;
  clientOut: Writable;
  upstreamIn: Writable;
  upstreamOut: Readable;
  mode?: "fail-closed" | "fail-open";
  approvalTimeoutMs?: number;
  pollIntervalMs?: number;
}

/**
 * Line buffer helper to parse complete newline-delimited JSON-RPC messages.
 */
function createLineReader(stream: Readable, onLine: (line: string) => void) {
  let buffer = "";
  stream.on("data", (chunk: Buffer | string) => {
    buffer += chunk.toString("utf8");
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed) {
        onLine(trimmed);
      }
    }
  });

  stream.on("end", () => {
    const trimmed = buffer.trim();
    if (trimmed) {
      onLine(trimmed);
    }
  });
}

/**
 * Transparent, deterministic MCP governance proxy.
 * Intercepts tools/call to enforce gate policies with fail-closed / fail-open
 * and shadow mode capabilities.
 */
export class McpGateProxy {
  private readonly gate: SonnevGate;
  private readonly clientIn: Readable;
  private readonly clientOut: Writable;
  private readonly upstreamIn: Writable;
  private readonly upstreamOut: Readable;
  private readonly mode: "fail-closed" | "fail-open";
  private readonly approvalTimeoutMs?: number;
  private readonly pollIntervalMs?: number;

  private readonly pendingToolActions = new Map<
    string | number,
    { actionId?: string; startTime: number }
  >();

  constructor(options: McpGateProxyOptions) {
    this.gate = options.gate;
    this.clientIn = options.clientIn;
    this.clientOut = options.clientOut;
    this.upstreamIn = options.upstreamIn;
    this.upstreamOut = options.upstreamOut;
    this.mode = options.mode ?? "fail-closed";
    this.approvalTimeoutMs = options.approvalTimeoutMs;
    this.pollIntervalMs = options.pollIntervalMs;

    this.setupListeners();
  }

  private setupListeners() {
    // 1. Process client input lines
    createLineReader(this.clientIn, (line) => {
      this.handleClientMessage(line).catch((err) => {
        console.error("[SONNEV McpProxy] Error handling client message:", err);
      });
    });

    // 2. Process upstream responses
    createLineReader(this.upstreamOut, (line) => {
      this.handleUpstreamMessage(line).catch((err) => {
        console.error("[SONNEV McpProxy] Error handling upstream message:", err);
      });
    });
  }

  private async handleClientMessage(line: string) {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line);
    } catch {
      // Pass unparseable line through directly
      this.writeUpstream(line);
      return;
    }

    // Check if message is a tools/call request
    if ("method" in msg && msg.method === "tools/call" && msg.id !== undefined) {
      await this.handleToolCall(msg as JsonRpcRequest);
      return;
    }

    // Passthrough all other messages (initialize, tools/list, notifications, ping)
    this.writeUpstream(line);
  }

  private async handleToolCall(request: JsonRpcRequest) {
    const toolName = request.params?.name;
    const toolArgs = request.params?.arguments || {};
    const startTime = Date.now();

    let check: CheckActionResponse | null = null;
    try {
      check = await this.gate.checkAction({
        tool: toolName,
        params: toolArgs,
      });
    } catch (err: any) {
      if (this.mode === "fail-open") {
        console.warn(
          `[SONNEV McpProxy] Gateway unreachable (${err.message}). Failing open for tool '${toolName}'.`
        );
        this.writeUpstream(JSON.stringify(request));
        return;
      }

      // Fail closed (default)
      this.sendClientError(
        request.id!,
        `[SONNEV Gate Security Error]: Gateway unreachable. Failing closed (fail-closed mode: ${err.message})`
      );
      return;
    }

    // Handle immediate Deny
    if (check.decision === "deny" && !check.shadowMode) {
      this.sendClientError(
        request.id!,
        `[SONNEV Gate Policy Denied]: ${check.reason || "Action rejected by policy"}`
      );
      return;
    }

    // Handle Human Approval Wait
    if (check.decision === "pending_approval" && !check.shadowMode) {
      try {
        await this.gate.waitForApproval(check.id, {
          timeoutMs: this.approvalTimeoutMs,
          pollIntervalMs: this.pollIntervalMs,
        });
      } catch (apprErr: any) {
        this.sendClientError(
          request.id!,
          `[SONNEV Gate Approval Rejected]: ${apprErr.message}`
        );
        return;
      }
    }

    // Action is Allowed (or Shadow Mode active)
    this.pendingToolActions.set(request.id!, {
      actionId: check.id,
      startTime,
    });

    this.writeUpstream(JSON.stringify(request));
  }

  private async handleUpstreamMessage(line: string) {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line);
    } catch {
      this.writeClient(line);
      return;
    }

    // Check if this is a response to an intercepted tools/call
    if ("id" in msg && msg.id !== undefined && this.pendingToolActions.has(msg.id)) {
      const pending = this.pendingToolActions.get(msg.id)!;
      this.pendingToolActions.delete(msg.id);

      const durationMs = Date.now() - pending.startTime;

      if (pending.actionId) {
        const isError =
          Boolean((msg as JsonRpcResponse).error) ||
          Boolean((msg as any)?.result?.isError);
        const output = (msg as JsonRpcResponse).result?.content ?? (msg as JsonRpcResponse).result;
        const error = (msg as JsonRpcResponse).error?.message;

        this.gate
          .reportResult(pending.actionId, {
            status: isError ? "failure" : "success",
            output,
            error,
            durationMs,
          })
          .catch(() => {});
      }
    }

    // Forward upstream response to client
    this.writeClient(line);
  }

  private sendClientError(id: string | number, errorMessage: string) {
    const errorResponse: JsonRpcResponse = {
      jsonrpc: "2.0",
      id,
      result: {
        content: [
          {
            type: "text",
            text: errorMessage,
          },
        ],
        isError: true,
      },
    };

    this.writeClient(JSON.stringify(errorResponse));
  }

  private writeClient(data: string) {
    this.clientOut.write(data + "\n");
  }

  private writeUpstream(data: string) {
    this.upstreamIn.write(data + "\n");
  }
}
