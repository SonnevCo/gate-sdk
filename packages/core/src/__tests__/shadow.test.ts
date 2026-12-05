import { describe, expect, it } from "vitest";
import { evaluatePolicy, evaluatePolicies } from "../engine/evaluator.js";
import { calculateEventHash, verifyAuditChain } from "../audit/chain.js";
import type { ActionRequest, Policy, AuditEventRecord } from "../types/policy.js";

describe("Shadow Mode Evaluation", () => {
  const transferPolicy: Policy = {
    id: "pol_transfer",
    name: "Transfer Policy",
    version: "1.0.0",
    tool: "transfer_funds",
    rules: [
      {
        id: "rule_deny_large",
        name: "Deny large transfers",
        priority: 1,
        effect: "deny",
        reason: "Transfers over $10,000 are strictly denied",
        conditions: [
          {
            field: "amount",
            operator: ">",
            value: 10000,
          },
        ],
      },
      {
        id: "rule_approval_medium",
        name: "Require approval for medium transfers",
        priority: 5,
        effect: "require_approval",
        reason: "Transfers over $1,000 require human review",
        conditions: [
          {
            field: "amount",
            operator: ">",
            value: 1000,
          },
        ],
      },
      {
        id: "rule_allow_small",
        name: "Allow small transfers",
        priority: 10,
        effect: "allow",
        reason: "Transfers under $1,000 are allowed",
        conditions: [
          {
            field: "amount",
            operator: "<=",
            value: 1000,
          },
        ],
      },
    ],
  };

  it("should ignore request-level shadowMode flag and enforce deny when policy/agent is enforce", () => {
    const action = {
      agentId: "agent_007",
      tool: "transfer_funds",
      params: { amount: 50000 },
      shadowMode: true, // Agent attempts bypass
    } as ActionRequest;

    const res = evaluatePolicy(transferPolicy, action);
    expect(res.decision).toBe("deny");
    expect(res.shadowMode).toBeUndefined();
    expect(res.shadowDecision).toBeUndefined();
    expect(res.matchedRule?.id).toBe("rule_deny_large");
  });

  it("should bypass deny and return allow when policy.mode is shadow", () => {
    const shadowPolicy: Policy = {
      ...transferPolicy,
      mode: "shadow",
    };
    const action: ActionRequest = {
      agentId: "agent_007",
      tool: "transfer_funds",
      params: { amount: 50000 },
    };

    const res = evaluatePolicy(shadowPolicy, action);
    expect(res.decision).toBe("allow");
    expect(res.shadowMode).toBe(true);
    expect(res.shadowDecision).toBe("deny");
    expect(res.reason).toContain("[Shadow Mode]");
    expect(res.matchedRule?.id).toBe("rule_deny_large");
  });

  it("should bypass require_approval and return allow when agentMode is shadow", () => {
    const action: ActionRequest = {
      agentId: "agent_007",
      tool: "transfer_funds",
      params: { amount: 5000 },
    };

    const res = evaluatePolicy(transferPolicy, action, { agentMode: "shadow" });
    expect(res.decision).toBe("allow");
    expect(res.shadowMode).toBe(true);
    expect(res.shadowDecision).toBe("require_approval");
    expect(res.reason).toContain("[Shadow Mode]");
    expect(res.matchedRule?.id).toBe("rule_approval_medium");
  });

  it("should return allow with shadowDecision allow when rule allows in shadow mode", () => {
    const shadowPolicy: Policy = {
      ...transferPolicy,
      mode: "shadow",
    };
    const action: ActionRequest = {
      agentId: "agent_007",
      tool: "transfer_funds",
      params: { amount: 200 },
    };

    const res = evaluatePolicy(shadowPolicy, action);
    expect(res.decision).toBe("allow");
    expect(res.shadowMode).toBe(true);
    expect(res.shadowDecision).toBe("allow");
  });

  it("should bypass default deny when policy mode is shadow", () => {
    const shadowPolicy: Policy = {
      ...transferPolicy,
      mode: "shadow",
    };

    const action: ActionRequest = {
      agentId: "agent_007",
      tool: "other_tool", // Mismatched tool -> normally default deny
      params: {},
    };

    const res = evaluatePolicy(shadowPolicy, action);
    expect(res.decision).toBe("allow");
    expect(res.shadowMode).toBe(true);
    expect(res.shadowDecision).toBe("deny");
  });

  it("should preserve shadow semantics across evaluatePolicies when agentMode is shadow", () => {
    const action: ActionRequest = {
      agentId: "agent_007",
      tool: "transfer_funds",
      params: { amount: 25000 },
    };

    const res = evaluatePolicies([transferPolicy], action, { agentMode: "shadow" });
    expect(res.decision).toBe("allow");
    expect(res.shadowMode).toBe(true);
    expect(res.shadowDecision).toBe("deny");
    expect(res.reason).toContain("[Shadow Mode]");
  });

  it("should calculate and verify hash chains containing shadow audit events", () => {
    const event1: AuditEventRecord = {
      prevEventHash: "GENESIS_0000000000000000000000000000000000000000000000000000000000000000",
      eventId: "evt_1",
      orgId: "org_1",
      agentId: "agent_1",
      tool: "transfer_funds",
      timestamp: "2026-10-22T10:00:00Z",
      decision: "allow",
      shadow: true,
      shadowDecision: "deny",
      reason: "[Shadow Mode] DENY bypassed for observation: Transfers over $10,000 are strictly denied",
      params: { amount: 50000 },
      hash: "",
    };
    event1.hash = calculateEventHash(event1);

    const verification = verifyAuditChain([event1]);
    expect(verification.isValid).toBe(true);
  });
});
