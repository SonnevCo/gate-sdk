import { z } from "zod";
import {
  verifySignedReceipt,
  type SignedReceipt,
  type ReceiptVerificationResult,
} from "@sonnevhq/core";

import {
  ApprovalRejectedError,
  ApprovalTimeoutError,
  GateError,
  GateUnreachableError,
  PolicyDeniedError,
  VerificationFailedError,
} from "./errors.js";
import type {
  ActionStatusResponse,
  CheckActionResponse,
  GateConfig,
  WrapOptions,
} from "./types.js";

export const CheckActionResponseSchema = z.object({
  id: z.string().min(1),
  decision: z.enum(["allow", "deny", "pending_approval"]),
  shadowMode: z.boolean().optional(),
  shadowDecision: z.enum(["allow", "deny", "pending_approval"]).optional(),
  reason: z.string().optional(),
  matchedRule: z
    .object({
      id: z.string(),
      name: z.string(),
      priority: z.number().optional(),
      reason: z.string().optional(),
    })
    .optional(),
  approvalId: z.string().optional(),
  rateLimitRemaining: z.number().optional(),
  receipt: z.record(z.unknown()).optional(),
});


export const ActionStatusResponseSchema = z.object({
  id: z.string().min(1),
  status: z.enum([
    "pending",
    "allowed",
    "approved",
    "rejected",
    "executed",
    "failed",
    "failed_verification",
    "expired",
    "cancelled",
  ]),
  decision: z.enum(["allow", "deny", "pending_approval"]).optional(),
  reason: z.string().optional(),
  tool: z.string().optional(),
  action: z.string().optional(),
  params: z.record(z.unknown()).optional(),
  approval: z.record(z.unknown()).optional(),
});

export class SonnevGate {
  private readonly apiKey: string;
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly pollIntervalMs: number;
  private readonly approvalTimeoutMs: number;

  constructor(config: GateConfig = {}) {
    const key =
      config.apiKey ||
      (typeof process !== "undefined" ? process.env?.["SONNEV_GATE_API_KEY"] : undefined);

    if (!key) {
      throw new GateError(
        "SONNEV Gate API key is required. Set SONNEV_GATE_API_KEY environment variable or pass apiKey in constructor."
      );
    }

    this.apiKey = key;

    this.endpoint = (
      config.endpoint ||
      (typeof process !== "undefined" ? process.env?.["SONNEV_GATE_URL"] : undefined) ||
      "http://localhost:3000"
    ).replace(/\/$/, "");

    this.timeoutMs = config.timeoutMs ?? 5000;
    this.pollIntervalMs = config.pollIntervalMs ?? 1000;
    this.approvalTimeoutMs = config.approvalTimeoutMs ?? 900_000; // 15 mins
  }

  /**
   * Pre-execution policy check.
   * Fails closed if the gateway is unreachable.
   */
  public async checkAction(params: {
    tool: string;
    action?: string;
    params?: Record<string, unknown>;
  }): Promise<CheckActionResponse> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
        "User-Agent": "SONNEV-Gate-SDK/0.1.0",
      };

      const response = await fetch(`${this.endpoint}/api/v1/actions/check`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          tool: params.tool,
          action: params.action,
          params: params.params || {},
        }),
        signal: controller.signal,
      });

      if (response.status === 401 || response.status === 403) {
        const errorData = await response.json().catch(() => ({}));
        throw new GateError(
          errorData.error || `Authentication failed with status ${response.status}`
        );
      }

      if (!response.ok) {
        throw new GateUnreachableError(
          `Gateway returned non-success HTTP status ${response.status}. Failing closed.`
        );
      }

      const json = await response.json().catch(() => ({}));
      const parseResult = CheckActionResponseSchema.safeParse(json);
      if (!parseResult.success) {
        throw new GateUnreachableError(
          `Gateway returned invalid response format: ${parseResult.error.message}. Failing closed.`
        );
      }

      return parseResult.data as CheckActionResponse;
    } catch (err: any) {
      if (err instanceof GateError) {
        throw err;
      }
      // Any network drop, DNS failure, or aborted timeout fails closed
      throw new GateUnreachableError(
        `Failed to reach SONNEV Gate at ${this.endpoint}: ${err.message}. Failing closed.`
      );
    } finally {
      clearTimeout(timeout);
    }
  }


  /**
   * Queries status of an action request.
   */
  public async getActionStatus(actionId: string): Promise<ActionStatusResponse> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(`${this.endpoint}/api/v1/actions/${actionId}`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
        },
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new GateUnreachableError(
          `Failed to get action status (${response.status})`
        );
      }

      const json = await response.json().catch(() => ({}));
      const parseResult = ActionStatusResponseSchema.safeParse(json);
      if (!parseResult.success) {
        throw new GateUnreachableError(
          `Gateway returned invalid status format: ${parseResult.error.message}`
        );
      }

      return parseResult.data as ActionStatusResponse;
    } catch (err: any) {
      if (err instanceof GateError) throw err;
      throw new GateUnreachableError(`Gateway unreachable: ${err.message}`);
    } finally {
      clearTimeout(timeout);
    }
  }

  /**
   * Waits for a pending approval action until approved, rejected, or expired.
   * Retries transient network/5xx errors while polling until approval timeout expires.
   */
  public async waitForApproval(
    actionId: string,
    options?: { timeoutMs?: number; pollIntervalMs?: number }
  ): Promise<ActionStatusResponse> {
    const maxWait = options?.timeoutMs ?? this.approvalTimeoutMs;
    const interval = options?.pollIntervalMs ?? this.pollIntervalMs;
    const startTime = Date.now();

    while (Date.now() - startTime < maxWait) {
      await sleep(interval);
      let status: ActionStatusResponse;
      try {
        status = await this.getActionStatus(actionId);
      } catch (err: any) {
        // Retry transient errors while polling until maxWait expires
        if (Date.now() - startTime < maxWait) {
          continue;
        }
        throw err;
      }

      if (status.status === "approved" || (status.decision === "allow" && status.status !== "pending")) {
        return status;
      }

      if (status.status === "rejected" || status.decision === "deny") {
        throw new ApprovalRejectedError(actionId, status.reason);
      }

      if (status.status === "expired") {
        throw new ApprovalTimeoutError("Approval request expired", actionId);
      }
    }

    throw new ApprovalTimeoutError(
      `Approval wait timed out after ${maxWait}ms`,
      actionId
    );
  }

  /**
   * Reports execution outcome back to the gateway.
   */
  public async reportResult(
    actionId: string,
    result: {
      status: "success" | "failure" | "failed_verification" | "recovered";
      output?: unknown;
      error?: string;
      durationMs?: number;
    }
  ): Promise<void> {
    try {
      await fetch(`${this.endpoint}/api/v1/actions/${actionId}/result`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(result),
      });
    } catch (err: any) {
      console.warn(
        `[SONNEV Gate] Failed to report action result for ${actionId}:`,
        err.message
      );
    }
  }

  /**
   * Wraps an arbitrary tool execution function with policy check, human approval,
   * verification, and outcome reporting.
   *
   * @param toolFn Function implementing the tool logic
   * @param options Policy options including tool name, verification, and recovery
   */
  public wrap<TParams = any, TResult = any>(
    toolFn: (params: TParams) => Promise<TResult> | TResult,
    options: WrapOptions<TParams, TResult>
  ): (params: TParams) => Promise<TResult> {
    return async (params: TParams): Promise<TResult> => {
      // 1. Pre-execution policy check (fails closed if unreachable)
      const check = await this.checkAction({
        tool: options.tool,
        action: options.action,
        params: (params as Record<string, unknown>) || {},
      });

      // 2. Immediate Deny (only in enforce mode)
      if (check.decision === "deny" && !check.shadowMode) {
        throw new PolicyDeniedError(check.reason, check.id, check.matchedRule);
      }

      // 3. Human Approval Wait (only in enforce mode)
      let approvedStatus: ActionStatusResponse | null = null;
      if (check.decision === "pending_approval" && !check.shadowMode) {
        approvedStatus = await this.waitForApproval(check.id, {
          timeoutMs: options.approvalTimeoutMs,
          pollIntervalMs: options.pollIntervalMs,
        });
      }

      // 4. Execution ONLY if strictly authorized or shadow mode
      const isAllowed = check.decision === "allow" || check.shadowMode === true;
      const isApproved = approvedStatus?.status === "approved" || approvedStatus?.decision === "allow";

      if (!isAllowed && !isApproved) {
        throw new PolicyDeniedError(
          check.reason || "Action was not authorized for execution",
          check.id,
          check.matchedRule
        );
      }

      // 4b. Pre-execution in-flight safety check (catches emergency stop race conditions)
      if (options.recheckBeforeExecution || approvedStatus) {
        try {
          const latest = await this.getActionStatus(check.id);
          if (
            latest.status === "cancelled" ||
            latest.status === "rejected" ||
            latest.decision === "deny"
          ) {
            throw new PolicyDeniedError(
              latest.reason || "Action was halted by an emergency stop prior to execution",
              check.id
            );
          }
        } catch (err: any) {
          if (err instanceof PolicyDeniedError) {
            throw err;
          }
          // If network error during re-check, fail closed
          throw new PolicyDeniedError(
            `Execution halted: pre-execution safety verification failed: ${err.message}`,
            check.id
          );
        }
      }


      // 5. Execution
      const startTime = Date.now();
      let result: TResult;

      try {
        result = await toolFn(params);
      } catch (execError: any) {
        const durationMs = Date.now() - startTime;
        await this.reportResult(check.id, {
          status: "failure",
          error: execError.message || String(execError),
          durationMs,
        });

        if (options.recover) {
          const recovered = await options.recover(execError, params);
          if (recovered !== undefined) {
            await this.reportResult(check.id, {
              status: "recovered",
              output: recovered,
              durationMs,
            });
            return recovered;
          }
        }

        throw execError;
      }

      const durationMs = Date.now() - startTime;

      // 5. Post-Execution Verification Hook
      if (options.verify) {
        let isValid = true;
        let failureReason = "Verification criteria not satisfied";

        try {
          const verifyOutput = await options.verify(result, params);
          if (typeof verifyOutput === "boolean") {
            isValid = verifyOutput;
          } else if (verifyOutput && typeof verifyOutput === "object") {
            isValid = verifyOutput.valid;
            if (verifyOutput.reason) failureReason = verifyOutput.reason;
          }
        } catch (verifyErr: any) {
          isValid = false;
          failureReason = `Verification hook threw: ${verifyErr.message}`;
        }

        if (!isValid) {
          await this.reportResult(check.id, {
            status: "failed_verification",
            error: failureReason,
            output: result,
            durationMs,
          });

          if (options.recover) {
            try {
              const recovered = await options.recover(
                new Error(failureReason),
                params
              );
              if (recovered !== undefined) {
                await this.reportResult(check.id, {
                  status: "recovered",
                  output: recovered,
                  durationMs,
                });
                return recovered;
              }
            } catch (recoverErr) {
              console.warn(
                "[SONNEV Gate] Recovery hook threw after verification failure:",
                recoverErr
              );
            }
          }

          throw new VerificationFailedError(failureReason, check.id);
        }
      }

      // 6. Report Success Outcome
      await this.reportResult(check.id, {
        status: "success",
        output: result,
        durationMs,
      });

      return result;
    };
  }

  /**
   * Verifies an Ed25519 signed receipt offline without network calls.
   */
  public verifyReceipt(
    receipt: SignedReceipt,
    expectedPublicKey?: string
  ): ReceiptVerificationResult {
    return verifySignedReceipt(receipt, expectedPublicKey);
  }

  /**
   * Activates an emergency stop for an agent or organization-wide.
   * Immediately suspends agents, halts in-flight authorizations, and fails closed.
   */
  public async emergencyStop(options: {
    agentId?: string;
    orgWide?: boolean;
    reason: string;
  }): Promise<{ success: boolean; stopped: any }> {
    const res = await fetch(`${this.endpoint}/api/v1/emergency-stop`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(options),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new GateError(data.error || data.message || "Failed to trigger emergency stop");
    }
    return data;
  }

  /**
   * Restores governance after an emergency stop. Requires organization owner privileges.
   */
  public async restoreEmergencyStop(options: {
    agentId?: string;
    orgWide?: boolean;
    reason?: string;
  } = {}): Promise<{ success: boolean; restored: any }> {
    const res = await fetch(`${this.endpoint}/api/v1/emergency-stop/restore`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(options),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new GateError(data.error || data.message || "Failed to restore emergency stop");
    }
    return data;
  }
}


function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
