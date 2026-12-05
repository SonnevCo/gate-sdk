import type {
  ActionRequest,
  Condition,
  ConditionOperator,
  Effect,
  EvaluationOptions,
  EvaluationResult,
  LeafCondition,
  LogicalCondition,
  ParamType,
  Policy,
  Rule,
} from "../types/policy.js";

import {
  DEFAULT_TOOL_PARAM_SCHEMAS,
  isLeafCondition,
  isLogicalCondition,
} from "../types/policy.js";
import { redactSensitiveParams } from "./redactor.js";

/**
 * Deterministically evaluates an ActionRequest against a Policy.
 * - Rules are evaluated in strict priority order (lower number = higher priority).
 * - First-match-wins.
 * - If no rules match, enforces default-deny.
 */
export function evaluatePolicy(
  policy: Policy,
  action: ActionRequest,
  options?: EvaluationOptions
): EvaluationResult {
  const isShadow = options?.agentMode === "shadow" || policy.mode === "shadow";
  const timestamp = new Date().toISOString();
  const redactedParams = redactSensitiveParams(
    action.params,
    policy.sensitiveParams || []
  );

  const formatResult = (
    decision: Effect,
    reason: string,
    evaluatedRulesCount: number,
    matchedRule?: EvaluationResult["matchedRule"]
  ): EvaluationResult => {
    if (isShadow) {
      return {
        decision: "allow",
        shadowMode: true,
        shadowDecision: decision,
        matchedRule,
        reason:
          decision === "allow"
            ? reason
            : `[Shadow Mode] ${decision.toUpperCase()} bypassed for observation: ${reason}`,
        evaluatedRulesCount,
        redactedParams,
        timestamp,
      };
    }
    return {
      decision,
      matchedRule,
      reason,
      evaluatedRulesCount,
      redactedParams,
      timestamp,
    };
  };

  // 1. Check Tool matching
  if (policy.tool !== "*" && policy.tool !== action.tool) {
    return formatResult(
      "deny",
      `Default deny: policy is scoped to tool '${policy.tool}' but action requested tool '${action.tool}'`,
      0
    );
  }

  // 2. Check Action matching (if policy specifies an action)
  if (policy.action && policy.action !== "*") {
    if (!action.action || policy.action !== action.action) {
      return formatResult(
        "deny",
        `Default deny: policy is scoped to action '${policy.action}' but ${action.action ? `request was '${action.action}'` : "no action was specified in request"}`,
        0
      );
    }
  }

  // 3. Check Agent matching (if policy specifies an agentId)
  if (
    policy.agentId &&
    policy.agentId !== "*" &&
    policy.agentId !== action.agentId
  ) {
    return formatResult(
      "deny",
      `Default deny: policy is scoped to agent '${policy.agentId}' but request was by '${action.agentId}'`,
      0
    );
  }

  // 3b. Validate typed param schemas: if any field referenced by rules is missing, null, or wrong-typed => deny
  const toolParamSchema =
    options?.toolSchemas?.[policy.tool] ||
    DEFAULT_TOOL_PARAM_SCHEMAS[policy.tool] ||
    {};
  const mergedSchema: Record<string, ParamType> = {
    ...toolParamSchema,
    ...(policy.paramSchema || {}),
  };

  const agentContext: Record<string, unknown> = {
    id: action.agentId,
    ...(action.agent || {}),
    trust_level: action.agent?.trustLevel ?? (action.agent as Record<string, unknown> | undefined)?.trust_level,
    trustLevel: action.agent?.trustLevel ?? (action.agent as Record<string, unknown> | undefined)?.trust_level,
    status: action.agent?.status,
    owner: action.agent?.owner,
    permissions: action.agent?.permissions,
    restrictions: action.agent?.restrictions,
  };
  const contextParams: Record<string, unknown> = {
    ...action.params,
    agent: agentContext,
  };

  const referencedFieldsWithTypes = collectReferencedFieldsWithTypes(policy.rules || []);

  for (const { field, inferredType } of referencedFieldsWithTypes) {
    const isRequiredBySchema = Boolean(mergedSchema[field]);
    const expectedType = mergedSchema[field] || inferredType;
    const val = field.startsWith("agent.")
      ? extractValueByDotPath(contextParams, field)
      : extractValueByDotPath(action.params, field);

    // If field is in the typed param schema for this tool/policy: missing or null is denied
    if (isRequiredBySchema) {
      if (val === undefined || val === null) {
        return formatResult(
          "deny",
          `Default deny: parameter '${field}' is required by rule schema but missing or null`,
          0
        );
      }
    }

    // If value is provided (or required), validate type
    if (val !== undefined && val !== null && expectedType) {
      let typeMatches = false;
      if (expectedType === "string") {
        typeMatches = typeof val === "string";
      } else if (expectedType === "number") {
        typeMatches = typeof val === "number" && !isNaN(val);
      } else if (expectedType === "boolean") {
        typeMatches = typeof val === "boolean";
      } else if (expectedType === "array") {
        typeMatches = Array.isArray(val);
      } else if (expectedType === "object") {
        typeMatches = typeof val === "object" && val !== null && !Array.isArray(val);
      }

      if (!typeMatches) {
        return formatResult(
          "deny",
          `Default deny: parameter '${field}' expected type '${expectedType}' but got '${Array.isArray(val) ? "array" : typeof val}'`,
          0
        );
      }
    }
  }

  // 4. Sort rules deterministically: explicit priority ascending, then stable ID tie-breaker
  const sortedRules = [...(policy.rules || [])].sort((a, b) => {
    if (a.priority !== b.priority) {
      return a.priority - b.priority;
    }
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  let evaluatedRulesCount = 0;

  // 5. Evaluate rules in order: first-match-wins
  for (const rule of sortedRules) {
    evaluatedRulesCount++;
    const isMatch = evaluateRuleConditions(rule.conditions, contextParams);

    if (isMatch) {
      return formatResult(
        rule.effect,
        rule.reason,
        evaluatedRulesCount,
        {
          id: rule.id,
          name: rule.name,
          priority: rule.priority,
          effect: rule.effect,
          reason: rule.reason,
        }
      );
    }
  }

  // 6. Default Deny when no rules match
  return formatResult(
    "deny",
    "Default deny: no matching policy rule authorized this action",
    evaluatedRulesCount
  );
}

/**
 * Collects all parameter field dot-paths referenced in rule conditions along with inferred types.
 */
interface ReferencedFieldInfo {
  field: string;
  inferredType?: ParamType;
  hasValueCheck: boolean;
}

export function collectReferencedFieldsWithTypes(rules: Rule[]): ReferencedFieldInfo[] {
  const map = new Map<string, ReferencedFieldInfo>();

  function walk(cond: Condition) {
    if (isLeafCondition(cond)) {
      const existing = map.get(cond.field) || {
        field: cond.field,
        hasValueCheck: false,
      };

      if (cond.operator !== "not_exists") {
        existing.hasValueCheck = true;
      }

      if (
        cond.operator === "<" ||
        cond.operator === "<=" ||
        cond.operator === ">" ||
        cond.operator === ">="
      ) {
        existing.inferredType = "number";
      } else if (
        cond.operator === "starts_with" ||
        cond.operator === "ends_with" ||
        cond.operator === "regex"
      ) {
        existing.inferredType = "string";
      } else if (cond.operator === "==" || cond.operator === "!=") {
        if (typeof cond.value === "number") {
          existing.inferredType = "number";
        } else if (typeof cond.value === "string") {
          existing.inferredType = "string";
        } else if (typeof cond.value === "boolean") {
          existing.inferredType = "boolean";
        }
      } else if (cond.operator === "in" || cond.operator === "not_in") {
        if (Array.isArray(cond.value) && cond.value.length > 0) {
          const first = cond.value[0];
          if (typeof first === "number") existing.inferredType = "number";
          else if (typeof first === "string") existing.inferredType = "string";
        }
      }

      map.set(cond.field, existing);
    } else if (isLogicalCondition(cond)) {
      if (cond.and) cond.and.forEach(walk);
      if (cond.or) cond.or.forEach(walk);
      if (cond.not) walk(cond.not);
    }
  }

  for (const rule of rules) {
    if (Array.isArray(rule.conditions)) {
      rule.conditions.forEach(walk);
    } else {
      walk(rule.conditions);
    }
  }

  return Array.from(map.values());
}


/**
 * Evaluates multiple matching policies against an ActionRequest.
 * Enforces "deny wins" semantics:
 * - If any matching policy denies, the overall decision is deny.
 * - Else if any matching policy requires approval, the decision is require_approval.
 * - Else (all allow) the decision is allow.
 */
export function evaluatePolicies(
  policies: Policy[],
  action: ActionRequest,
  options?: EvaluationOptions
): EvaluationResult {
  const timestamp = new Date().toISOString();
  const isGlobalShadow = options?.agentMode === "shadow";

  if (!policies || policies.length === 0) {
    const defaultReason = "Default deny: no policies configured or matched for this action";
    if (isGlobalShadow) {
      return {
        decision: "allow",
        shadowMode: true,
        shadowDecision: "deny",
        reason: `[Shadow Mode] DENY bypassed for observation: ${defaultReason}`,
        evaluatedRulesCount: 0,
        redactedParams: redactSensitiveParams(action.params, []),
        timestamp,
      };
    }
    return {
      decision: "deny",
      reason: defaultReason,
      evaluatedRulesCount: 0,
      redactedParams: redactSensitiveParams(action.params, []),
      timestamp,
    };
  }

  const results: EvaluationResult[] = [];
  let totalRulesEvaluated = 0;
  const allSensitiveParams: string[] = [];

  for (const policy of policies) {
    if (policy.sensitiveParams) {
      allSensitiveParams.push(...policy.sensitiveParams);
    }
    const res = evaluatePolicy(policy, action, options);
    totalRulesEvaluated += res.evaluatedRulesCount;
    results.push(res);
  }

  const combinedRedactedParams = redactSensitiveParams(action.params, allSensitiveParams);

  if (isGlobalShadow) {
    const shadowDeny = results.find((r) => (r.shadowDecision || r.decision) === "deny");
    if (shadowDeny) {
      return {
        decision: "allow",
        shadowMode: true,
        shadowDecision: "deny",
        matchedRule: shadowDeny.matchedRule,
        reason: shadowDeny.reason,
        evaluatedRulesCount: totalRulesEvaluated,
        redactedParams: combinedRedactedParams,
        timestamp,
      };
    }
    const shadowApproval = results.find((r) => (r.shadowDecision || r.decision) === "require_approval");
    if (shadowApproval) {
      return {
        decision: "allow",
        shadowMode: true,
        shadowDecision: "require_approval",
        matchedRule: shadowApproval.matchedRule,
        reason: shadowApproval.reason,
        evaluatedRulesCount: totalRulesEvaluated,
        redactedParams: combinedRedactedParams,
        timestamp,
      };
    }
    const firstAllow = results[0]!;
    return {
      decision: "allow",
      shadowMode: true,
      shadowDecision: "allow",
      matchedRule: firstAllow.matchedRule,
      reason: firstAllow.reason || "Action authorized by policy",
      evaluatedRulesCount: totalRulesEvaluated,
      redactedParams: combinedRedactedParams,
      timestamp,
    };
  }

  // 1. Enforcing Deny wins
  const denyResult = results.find((r) => r.decision === "deny");
  if (denyResult) {
    return {
      ...denyResult,
      evaluatedRulesCount: totalRulesEvaluated,
      redactedParams: combinedRedactedParams,
    };
  }

  // 2. Enforcing Approval wins
  const approvalResult = results.find((r) => r.decision === "require_approval");
  if (approvalResult) {
    return {
      ...approvalResult,
      evaluatedRulesCount: totalRulesEvaluated,
      redactedParams: combinedRedactedParams,
    };
  }

  // 3. Shadow results (if some policies had shadow mode)
  const shadowDeny = results.find((r) => r.shadowMode && r.shadowDecision === "deny");
  if (shadowDeny) {
    return {
      ...shadowDeny,
      evaluatedRulesCount: totalRulesEvaluated,
      redactedParams: combinedRedactedParams,
    };
  }

  const shadowApproval = results.find((r) => r.shadowMode && r.shadowDecision === "require_approval");
  if (shadowApproval) {
    return {
      ...shadowApproval,
      evaluatedRulesCount: totalRulesEvaluated,
      redactedParams: combinedRedactedParams,
    };
  }

  // 4. All allow
  const firstAllow = results[0]!;
  return {
    decision: "allow",
    shadowMode: firstAllow.shadowMode,
    shadowDecision: firstAllow.shadowDecision,
    matchedRule: firstAllow.matchedRule,
    reason: firstAllow.reason || "Action authorized by policy",
    evaluatedRulesCount: totalRulesEvaluated,
    redactedParams: combinedRedactedParams,
    timestamp,
  };
}


/**
 * Evaluates rule conditions against provided action parameters.
 */
export function evaluateRuleConditions(
  conditions: Condition[] | LogicalCondition,
  params: Record<string, unknown>
): boolean {
  if (Array.isArray(conditions)) {
    // Array of conditions represents an implicit AND (all must match)
    if (conditions.length === 0) {
      return true; // empty condition set = catch-all match
    }
    return conditions.every((cond) => evaluateCondition(cond, params));
  }

  return evaluateLogicalCondition(conditions, params);
}

function evaluateCondition(
  condition: Condition,
  params: Record<string, unknown>
): boolean {
  if (isLeafCondition(condition)) {
    return evaluateLeafCondition(condition, params);
  }
  if (isLogicalCondition(condition)) {
    return evaluateLogicalCondition(condition, params);
  }
  return false;
}

function evaluateLogicalCondition(
  cond: LogicalCondition,
  params: Record<string, unknown>
): boolean {
  if (cond.and) {
    if (cond.and.length === 0) return true;
    const allAndMatch = cond.and.every((c) => evaluateCondition(c, params));
    if (!allAndMatch) return false;
  }

  if (cond.or) {
    if (cond.or.length === 0) return false;
    const anyOrMatches = cond.or.some((c) => evaluateCondition(c, params));
    if (!anyOrMatches) return false;
  }

  if (cond.not) {
    const notMatches = evaluateCondition(cond.not, params);
    if (notMatches) return false;
  }

  return true;
}

function evaluateLeafCondition(
  cond: LeafCondition,
  params: Record<string, unknown>
): boolean {
  const actualValue = extractValueByDotPath(params, cond.field);
  return compareValues(actualValue, cond.operator, cond.value);
}

/**
 * Extracts a value from a nested object using dot-notation.
 * e.g., 'payment.amount' -> params?.payment?.amount
 */
export function extractValueByDotPath(obj: unknown, path: string): unknown {
  if (!obj || typeof obj !== "object") return undefined;
  if (!path) return undefined;

  const parts = path.split(".");
  let current: any = obj;

  for (const part of parts) {
    if (current === null || current === undefined) {
      return undefined;
    }
    if (typeof current !== "object") {
      return undefined;
    }
    current = current[part];
  }

  return current;
}

/**
 * Safely compares values according to operator semantics.
 * Gracefully handles type mismatches and missing fields by returning false rather than throwing.
 */
export function compareValues(
  actual: unknown,
  operator: ConditionOperator,
  expected: unknown
): boolean {
  switch (operator) {
    case "exists":
      return actual !== undefined && actual !== null;

    case "not_exists":
      return actual === undefined || actual === null;

    case "==":
      return actual === expected;

    case "!=":
      return actual !== expected;

    case "<": {
      if (typeof actual !== "number" || typeof expected !== "number") return false;
      if (isNaN(actual) || isNaN(expected)) return false;
      return actual < expected;
    }

    case "<=": {
      if (typeof actual !== "number" || typeof expected !== "number") return false;
      if (isNaN(actual) || isNaN(expected)) return false;
      return actual <= expected;
    }

    case ">": {
      if (typeof actual !== "number" || typeof expected !== "number") return false;
      if (isNaN(actual) || isNaN(expected)) return false;
      return actual > expected;
    }

    case ">=": {
      if (typeof actual !== "number" || typeof expected !== "number") return false;
      if (isNaN(actual) || isNaN(expected)) return false;
      return actual >= expected;
    }

    case "in": {
      if (!Array.isArray(expected)) return false;
      return expected.includes(actual);
    }

    case "not_in": {
      if (!Array.isArray(expected)) return false;
      return !expected.includes(actual);
    }

    case "contains": {
      if (Array.isArray(actual)) {
        return actual.includes(expected);
      }
      if (typeof actual === "string" && typeof expected === "string") {
        return actual.includes(expected);
      }
      return false;
    }

    case "starts_with": {
      if (typeof actual !== "string" || typeof expected !== "string") return false;
      return actual.startsWith(expected);
    }

    case "ends_with": {
      if (typeof actual !== "string" || typeof expected !== "string") return false;
      return actual.endsWith(expected);
    }

    case "regex": {
      if (typeof actual !== "string" || typeof expected !== "string") return false;
      if (expected.length > 256 || actual.length > 4096) return false;
      try {
        const re = new RegExp(expected);
        return re.test(actual);
      } catch {
        return false;
      }
    }

    default:
      return false;
  }
}
