export interface GateConfig {
  /**
   * Agent API key. Defaults to process.env.SONNEV_GATE_API_KEY
   */
  apiKey?: string;

  /**
   * Gateway Base URL. Defaults to process.env.SONNEV_GATE_URL || "http://localhost:3000"
   */
  endpoint?: string;

  /**
   * Request timeout for gateway communication in ms (default: 5000ms).
   */
  timeoutMs?: number;

  /**
   * Polling frequency in ms when waiting on human approvals (default: 1000ms).
   */
  pollIntervalMs?: number;

  /**
   * Maximum duration in ms to wait for an approval before timing out (default: 900,000ms = 15m).
   */
  approvalTimeoutMs?: number;
}

export interface WrapOptions<TParams, TResult> {
  /**
   * Tool identifier as registered in SONNEV Gate policies (e.g. "send_payment").
   */
  tool: string;

  /**
   * Optional specific action name within the tool (e.g. "create", "delete").
   */
  action?: string;

  /**
   * Override polling interval for this tool in ms.
   */
  pollIntervalMs?: number;

  /**
   * Override approval wait timeout for this tool in ms.
   */
  approvalTimeoutMs?: number;

  /**
   * Whether to re-check authorization status immediately before tool invocation
   * to catch in-flight emergency stops and cancelled approvals (default: true).
   */
  recheckBeforeExecution?: boolean;

  /**
   * Post-execution verification hook.
   * Runs immediately after the tool function returns.
   * Return false or { valid: false, reason: "..." } to mark action failed_verification,
   * alert the incident room, and trigger an automated agent pause.
   */
  verify?: (
    result: TResult,
    params: TParams
  ) =>
    | Promise<boolean | { valid: boolean; reason?: string }>
    | boolean
    | { valid: boolean; reason?: string };

  /**
   * Optional recovery hook called when execution or verification fails.
   */
  recover?: (
    error: unknown,
    params: TParams
  ) => Promise<TResult | void> | TResult | void;
}

export interface CheckActionParams {
  tool: string;
  action?: string;
  params?: Record<string, unknown>;
  shadowMode?: boolean;
}

import type { SignedReceipt } from "@sonnevhq/core";

export interface CheckActionResponse {
  id: string;
  decision: "allow" | "pending_approval" | "deny";
  shadowMode?: boolean;
  shadowDecision?: "allow" | "pending_approval" | "deny";
  reason: string;
  matchedRule?: {
    id: string;
    name: string;
    priority: number;
    reason: string;
  };
  approvalId?: string;
  expiresAt?: string;
  receipt?: SignedReceipt;
}



export interface ActionStatusResponse {
  id: string;
  tool: string;
  action?: string;
  decision: "allow" | "pending_approval" | "deny";
  status:
    | "allowed"
    | "pending"
    | "approved"
    | "rejected"
    | "expired"
    | "executed"
    | "failed_verification"
    | "cancelled";
  reason?: string;
  approval?: {
    id: string;
    status: string;
    approverEmail?: string;
    note?: string;
    expiresAt: string;
  };
}
