export type Effect = "allow" | "require_approval" | "deny";

export type ConditionOperator =
  | "=="
  | "!="
  | "<"
  | "<="
  | ">"
  | ">="
  | "in"
  | "not_in"
  | "contains"
  | "starts_with"
  | "ends_with"
  | "regex"
  | "exists"
  | "not_exists";

export interface LeafCondition {
  field: string;
  operator: ConditionOperator;
  value?: unknown;
}

export interface LogicalCondition {
  and?: Condition[];
  or?: Condition[];
  not?: Condition;
}

export type Condition = LeafCondition | LogicalCondition;

export function isLogicalCondition(condition: Condition): condition is LogicalCondition {
  return "and" in condition || "or" in condition || "not" in condition;
}

export function isLeafCondition(condition: Condition): condition is LeafCondition {
  return "field" in condition && "operator" in condition;
}

export interface Rule {
  id: string;
  name: string;
  description?: string;
  priority: number; // lower number = higher priority (e.g. 1 is evaluated before 10)
  conditions: Condition[] | LogicalCondition;
  effect: Effect;
  reason: string;
}

export type ParamType = "string" | "number" | "boolean" | "array" | "object";

export interface Policy {
  id: string;
  name: string;
  description?: string;
  version: string;
  agentId?: string; // Optional: specific agent ID or "*" for all agents
  tool: string; // Tool name or "*" for wildcard
  action?: string; // Action name or "*" for wildcard
  mode?: "enforce" | "shadow"; // "enforce" (default) or "shadow" (audit-only/dry-run)
  paramSchema?: Record<string, ParamType>;
  sensitiveParams?: string[]; // Field paths to redact (e.g. ["card_number", "billing.cvv"])
  rules: Rule[];
}

export interface AgentIdentityContext {
  id?: string;
  name?: string;
  owner?: string | null;
  status?: "active" | "suspended" | "revoked" | "expired" | string;
  trustLevel?: "untrusted" | "standard" | "trusted" | "privileged" | string;
  trust_level?: "untrusted" | "standard" | "trusted" | "privileged" | string;
  permissions?: string[];
  restrictions?: string[];
  [key: string]: unknown;
}

export interface ActionRequest {
  agentId: string;
  tool: string;
  action?: string;
  params: Record<string, unknown>;
  agent?: AgentIdentityContext;
}

export interface EvaluationOptions {
  agentMode?: "enforce" | "shadow";
  toolSchemas?: Record<string, Record<string, ParamType>>;
}

export const DEFAULT_TOOL_PARAM_SCHEMAS: Record<string, Record<string, ParamType>> = {
  send_payment: {
    amount: "number",
    recipient_iban: "string",
    vendor_name: "string",
  },
  transfer_funds: {
    amount: "number",
    recipient: "string",
  },
  read_invoice: {
    invoice_id: "string",
  },
};

export interface EvaluationResult {
  decision: Effect;
  shadowMode?: boolean;
  shadowDecision?: Effect;
  matchedRule?: {
    id: string;
    name: string;
    priority: number;
    effect: Effect;
    reason: string;
  };
  reason: string;
  evaluatedRulesCount: number;
  redactedParams: Record<string, unknown>;
  timestamp: string;
}

export interface AuditEventPayload {
  prevEventHash: string;
  eventId: string;
  orgId: string;
  agentId: string;
  tool: string;
  action?: string;
  timestamp: string;
  decision: Effect;
  shadow?: boolean;
  shadowDecision?: Effect;
  ruleId?: string;
  ruleName?: string;
  reason: string;
  params: Record<string, unknown>;
  approverId?: string;
  approverEmail?: string;
  approvalNote?: string;
  outcome?: {
    status: "success" | "failure" | "failed_verification" | "recovered";
    output?: unknown;
    error?: string;
    durationMs?: number;
  };
}

export interface AuditEventRecord extends AuditEventPayload {
  hash: string;
}

