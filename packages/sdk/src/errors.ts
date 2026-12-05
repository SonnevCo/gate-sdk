export class GateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GateError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown when the SONNEV Gate API cannot be reached.
 * Enforcement fails closed: tool is NEVER executed.
 */
export class GateUnreachableError extends GateError {
  constructor(message: string = "SONNEV Gate is unreachable. Failing closed to prevent unauthorized tool execution.") {
    super(message);
    this.name = "GateUnreachableError";
  }
}

/**
 * Thrown when an action is denied by deterministic policy evaluation.
 */
export class PolicyDeniedError extends GateError {
  public readonly actionId?: string;
  public readonly reason: string;
  public readonly matchedRule?: {
    id: string;
    name: string;
    priority: number;
    reason: string;
  };

  constructor(
    reason: string,
    actionId?: string,
    matchedRule?: { id: string; name: string; priority: number; reason: string }
  ) {
    super(`Action blocked by policy: ${reason}`);
    this.name = "PolicyDeniedError";
    this.actionId = actionId;
    this.reason = reason;
    this.matchedRule = matchedRule;
  }
}

/**
 * Thrown when an approval request times out without human authorization.
 */
export class ApprovalTimeoutError extends GateError {
  public readonly actionId: string;

  constructor(message: string, actionId: string) {
    super(message);
    this.name = "ApprovalTimeoutError";
    this.actionId = actionId;
  }
}

/**
 * Thrown when a human approver explicitly rejects the requested action.
 */
export class ApprovalRejectedError extends GateError {
  public readonly actionId: string;
  public readonly reason?: string;

  constructor(actionId: string, reason?: string) {
    super(`Action rejected by approver: ${reason || "No rejection reason provided"}`);
    this.name = "ApprovalRejectedError";
    this.actionId = actionId;
    this.reason = reason;
  }
}

/**
 * Thrown when tool post-execution verification fails intent checking.
 */
export class VerificationFailedError extends GateError {
  public readonly actionId?: string;
  public readonly reason: string;

  constructor(reason: string, actionId?: string) {
    super(`Tool output failed post-execution verification: ${reason}`);
    this.name = "VerificationFailedError";
    this.actionId = actionId;
    this.reason = reason;
  }
}
