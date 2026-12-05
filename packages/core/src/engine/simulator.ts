import type { ActionRequest, Policy } from "../types/policy.js";
import { evaluatePolicy } from "./evaluator.js";

export interface SimulationAction {
  id?: string;
  tool: string;
  action?: string;
  params: Record<string, unknown>;
  agentId?: string;
  originalDecision?: "allow" | "deny" | "require_approval" | string;
  timestamp?: string;
}

export interface SimulationResultItem {
  actionId: string;
  tool: string;
  action?: string;
  params: Record<string, unknown>;
  draftDecision: "allow" | "deny" | "require_approval";
  draftMatchedRule?: {
    id: string;
    name: string;
    reason: string;
  };
  draftReason: string;
  activeDecision?: "allow" | "deny" | "require_approval" | string;
  activeMatchedRule?: {
    id: string;
    name: string;
    reason: string;
  };
  activeReason?: string;
  diff: "same" | "changed";
}

export interface SimulationReport {
  summary: {
    totalActions: number;
    same: number;
    changed: number;
    draftDecisions: {
      allow: number;
      deny: number;
      require_approval: number;
    };
    activeDecisions: {
      allow: number;
      deny: number;
      require_approval: number;
    };
  };
  results: SimulationResultItem[];
}

/**
 * Deterministically evaluates a draft policy against a batch of actions
 * and computes decision diffs vs active policy or historical decisions.
 *
 * Guarantees ZERO side-effects:
 * - Never invokes tools
 * - Never mutates database or writes audit events
 * - Pure in-memory computation
 */
export function simulatePolicy({
  draftPolicy,
  activePolicy,
  actions,
}: {
  draftPolicy: Policy;
  activePolicy?: Policy | null;
  actions: SimulationAction[];
}): SimulationReport {
  const results: SimulationResultItem[] = [];

  let sameCount = 0;
  let changedCount = 0;

  const draftCounts = { allow: 0, deny: 0, require_approval: 0 };
  const activeCounts = { allow: 0, deny: 0, require_approval: 0 };

  for (let i = 0; i < actions.length; i++) {
    const act = actions[i]!;
    const actionId = act.id || `act_sim_${i + 1}`;

    const req: ActionRequest = {
      tool: act.tool,
      action: act.action,
      params: act.params || {},
      agentId: act.agentId || "agt_sim",
    };

    // 1. Evaluate draft policy
    const draftRes = evaluatePolicy(draftPolicy, req);
    draftCounts[draftRes.decision]++;

    // 2. Evaluate active policy or historical baseline
    let activeDecision: string | undefined = act.originalDecision;
    let activeMatchedRule: SimulationResultItem["activeMatchedRule"] = undefined;
    let activeReason: string | undefined = undefined;

    if (activePolicy) {
      const activeRes = evaluatePolicy(activePolicy, req);
      activeDecision = activeRes.decision;
      activeReason = activeRes.reason;
      if (activeRes.matchedRule) {
        activeMatchedRule = {
          id: activeRes.matchedRule.id,
          name: activeRes.matchedRule.name,
          reason: activeRes.matchedRule.reason,
        };
      }
    }

    if (activeDecision && activeDecision in activeCounts) {
      activeCounts[activeDecision as keyof typeof activeCounts]++;
    }

    // 3. Compute diff
    const isDiff = activeDecision !== undefined && draftRes.decision !== activeDecision;
    if (isDiff) {
      changedCount++;
    } else {
      sameCount++;
    }

    results.push({
      actionId,
      tool: act.tool,
      action: act.action,
      params: act.params,
      draftDecision: draftRes.decision,
      draftMatchedRule: draftRes.matchedRule
        ? {
            id: draftRes.matchedRule.id,
            name: draftRes.matchedRule.name,
            reason: draftRes.matchedRule.reason,
          }
        : undefined,
      draftReason: draftRes.reason,
      activeDecision,
      activeMatchedRule,
      activeReason,
      diff: isDiff ? "changed" : "same",
    });
  }

  return {
    summary: {
      totalActions: actions.length,
      same: sameCount,
      changed: changedCount,
      draftDecisions: draftCounts,
      activeDecisions: activeCounts,
    },
    results,
  };
}
