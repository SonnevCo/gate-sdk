import { describe, expect, it } from "vitest";
import { evaluatePolicy } from "../engine/evaluator.js";
import { parsePolicy, parsePolicyJson, parsePolicyYaml } from "../parser.js";
import type { ActionRequest, Policy } from "../types/policy.js";

describe("Policy Engine - Evaluator", () => {
  const financePolicy: Policy = {
    id: "pol_finance_01",
    name: "Finance Ops Policy",
    version: "1.0.0",
    tool: "send_payment",
    sensitiveParams: ["card_number", "vendor.tax_id"],
    rules: [
      {
        id: "rule_low_value",
        name: "Auto-approve low value payments",
        priority: 10,
        effect: "allow",
        reason: "Payments under or equal to $500 are automatically authorized",
        conditions: [
          {
            field: "amount",
            operator: "<=",
            value: 500,
          },
        ],
      },
      {
        id: "rule_high_value",
        name: "Require approval for high value payments",
        priority: 20,
        effect: "require_approval",
        reason: "Payments over $500 require human operator signoff",
        conditions: [
          {
            field: "amount",
            operator: ">",
            value: 500,
          },
        ],
      },
      {
        id: "rule_deny_delete",
        name: "Deny delete operations",
        priority: 5,
        effect: "deny",
        reason: "Record deletion is strictly prohibited",
        conditions: [
          {
            field: "action_type",
            operator: "==",
            value: "delete",
          },
        ],
      },
    ],
  };

  it("should auto-allow payments <= 500", () => {
    const action: ActionRequest = {
      agentId: "agent_fin_01",
      tool: "send_payment",
      params: {
        amount: 250,
        recipient: "Acme Corp",
      },
    };

    const result = evaluatePolicy(financePolicy, action);
    expect(result.decision).toBe("allow");
    expect(result.matchedRule?.id).toBe("rule_low_value");
    expect(result.reason).toContain("under or equal to $500");
  });

  it("should auto-allow payments at exact boundary ($500)", () => {
    const action: ActionRequest = {
      agentId: "agent_fin_01",
      tool: "send_payment",
      params: {
        amount: 500,
        recipient: "Acme Corp",
      },
    };

    const result = evaluatePolicy(financePolicy, action);
    expect(result.decision).toBe("allow");
    expect(result.matchedRule?.id).toBe("rule_low_value");
  });

  it("should require approval for payments > 500", () => {
    const action: ActionRequest = {
      agentId: "agent_fin_01",
      tool: "send_payment",
      params: {
        amount: 1200,
        recipient: "Big Supplier Inc",
      },
    };

    const result = evaluatePolicy(financePolicy, action);
    expect(result.decision).toBe("require_approval");
    expect(result.matchedRule?.id).toBe("rule_high_value");
    expect(result.reason).toContain("require human operator signoff");
  });

  it("should prioritize high-priority rule (priority 5 deny before priority 10 allow)", () => {
    const action: ActionRequest = {
      agentId: "agent_fin_01",
      tool: "send_payment",
      params: {
        amount: 100, // matches <= 500 (priority 10)
        action_type: "delete", // matches delete (priority 5)
      },
    };

    const result = evaluatePolicy(financePolicy, action);
    expect(result.decision).toBe("deny");
    expect(result.matchedRule?.id).toBe("rule_deny_delete");
    expect(result.matchedRule?.priority).toBe(5);
  });

  it("should enforce default-deny when no rules match", () => {
    const policyWithUnmatchedRules: Policy = {
      id: "pol_strict",
      name: "Strict Policy",
      version: "1.0.0",
      tool: "data_export",
      rules: [
        {
          id: "rule_admins_only",
          name: "Admin export",
          priority: 1,
          effect: "allow",
          reason: "Admins can export",
          conditions: [
            {
              field: "user.role",
              operator: "==",
              value: "admin",
            },
          ],
        },
      ],
    };

    const action: ActionRequest = {
      agentId: "agent_guest",
      tool: "data_export",
      params: {
        user: { role: "guest" },
      },
    };

    const result = evaluatePolicy(policyWithUnmatchedRules, action);
    expect(result.decision).toBe("deny");
    expect(result.matchedRule).toBeUndefined();
    expect(result.reason).toContain("Default deny: no matching policy rule authorized this action");
  });

  it("should enforce default-deny when tool name does not match", () => {
    const action: ActionRequest = {
      agentId: "agent_fin_01",
      tool: "unauthorized_tool",
      params: {
        amount: 50,
      },
    };

    const result = evaluatePolicy(financePolicy, action);
    expect(result.decision).toBe("deny");
    expect(result.reason).toContain("policy is scoped to tool 'send_payment'");
  });

  it("should redact sensitive params in evaluation output", () => {
    const action: ActionRequest = {
      agentId: "agent_fin_01",
      tool: "send_payment",
      params: {
        amount: 100,
        card_number: "4111-2222-3333-4444",
        vendor: {
          name: "Stripe",
          tax_id: "99-1234567",
        },
      },
    };

    const result = evaluatePolicy(financePolicy, action);
    expect(result.decision).toBe("allow");
    expect(result.redactedParams["card_number"]).toBe("[REDACTED]");
    expect((result.redactedParams["vendor"] as any).tax_id).toBe("[REDACTED]");
    expect((result.redactedParams["vendor"] as any).name).toBe("Stripe");
    expect(result.redactedParams["amount"]).toBe(100);
  });

  describe("Edge cases & robustness", () => {
    it("should handle missing parameters gracefully without throwing", () => {
      const action: ActionRequest = {
        agentId: "agent_fin_01",
        tool: "send_payment",
        params: {}, // amount is missing completely
      };

      const result = evaluatePolicy(financePolicy, action);
      expect(result.decision).toBe("deny");
      expect(result.reason).toContain("Default deny");
    });

    it("should handle null and undefined parameter values safely", () => {
      const action: ActionRequest = {
        agentId: "agent_fin_01",
        tool: "send_payment",
        params: {
          amount: null,
          vendor: null,
        },
      };

      const result = evaluatePolicy(financePolicy, action);
      expect(result.decision).toBe("deny");
    });

    it("should handle type mismatch gracefully (string amount compared to number condition)", () => {
      const action: ActionRequest = {
        agentId: "agent_fin_01",
        tool: "send_payment",
        params: {
          amount: "five hundred", // string instead of number
        },
      };

      const result = evaluatePolicy(financePolicy, action);
      // "<=" with string vs number should evaluate to false and fall through to default deny
      expect(result.decision).toBe("deny");
    });

    it("should evaluate deep dot-paths correctly", () => {
      const deepPolicy: Policy = {
        id: "pol_deep",
        name: "Deep Object Policy",
        version: "1.0.0",
        tool: "cloud_deploy",
        rules: [
          {
            id: "rule_prod_approval",
            name: "Production approval",
            priority: 1,
            effect: "require_approval",
            reason: "Deploying to production requires signoff",
            conditions: [
              {
                field: "config.target.environment.name",
                operator: "==",
                value: "production",
              },
            ],
          },
        ],
      };

      const prodAction: ActionRequest = {
        agentId: "devops_agent",
        tool: "cloud_deploy",
        params: {
          config: {
            target: {
              environment: {
                name: "production",
              },
            },
          },
        },
      };

      const result = evaluatePolicy(deepPolicy, prodAction);
      expect(result.decision).toBe("require_approval");
      expect(result.matchedRule?.id).toBe("rule_prod_approval");
    });

    it("should evaluate regex, in, contains, and exists operators", () => {
      const operatorPolicy: Policy = {
        id: "pol_ops",
        name: "Operator test policy",
        version: "1.0.0",
        tool: "messaging",
        rules: [
          {
            id: "rule_email_regex",
            name: "Internal email only",
            priority: 1,
            effect: "allow",
            reason: "Allowed internal email",
            conditions: [
              {
                field: "recipient",
                operator: "regex",
                value: "^[a-z0-9._%+-]+@sonnev\\.com$",
              },
              {
                field: "tier",
                operator: "in",
                value: ["standard", "premium"],
              },
              {
                field: "payload.attachment",
                operator: "exists",
              },
            ],
          },
        ],
      };

      const validAction: ActionRequest = {
        agentId: "bot",
        tool: "messaging",
        params: {
          recipient: "security@sonnev.com",
          tier: "premium",
          payload: { attachment: "report.pdf" },
        },
      };

      const invalidEmailAction: ActionRequest = {
        agentId: "bot",
        tool: "messaging",
        params: {
          recipient: "attacker@external.com",
          tier: "premium",
          payload: { attachment: "report.pdf" },
        },
      };

      expect(evaluatePolicy(operatorPolicy, validAction).decision).toBe("allow");
      expect(evaluatePolicy(operatorPolicy, invalidEmailAction).decision).toBe("deny");
    });

    it("should evaluate complex logical conditions (or / not)", () => {
      const logicalPolicy: Policy = {
        id: "pol_logic",
        name: "Logical condition policy",
        version: "1.0.0",
        tool: "access_control",
        rules: [
          {
            id: "rule_composite",
            name: "Composite access",
            priority: 1,
            effect: "allow",
            reason: "Access permitted",
            conditions: {
              or: [
                { field: "department", operator: "==", value: "Engineering" },
                { field: "clearance", operator: ">=", value: 3 },
              ],
              not: { field: "account_locked", operator: "==", value: true },
            },
          },
        ],
      };

      // Engineering + not locked -> allow
      expect(
        evaluatePolicy(logicalPolicy, {
          agentId: "bot",
          tool: "access_control",
          params: { department: "Engineering", account_locked: false },
        }).decision
      ).toBe("allow");

      // Locked account -> deny
      expect(
        evaluatePolicy(logicalPolicy, {
          agentId: "bot",
          tool: "access_control",
          params: { department: "Engineering", account_locked: true },
        }).decision
      ).toBe("deny");
    });
  });

  describe("YAML and JSON parsing", () => {
    it("should parse policy from valid YAML string", () => {
      const yaml = `
id: pol_yaml_test
name: YAML Finance Policy
version: "1.0.0"
tool: send_payment
rules:
  - id: rule_yaml_allow
    name: Small payments
    priority: 1
    effect: allow
    reason: Small amounts approved
    conditions:
      - field: amount
        operator: "<="
        value: 100
`;

      const policy = parsePolicyYaml(yaml);
      expect(policy.id).toBe("pol_yaml_test");
      expect(policy.rules).toHaveLength(1);
      expect(policy.rules[0]?.effect).toBe("allow");

      const result = evaluatePolicy(policy, {
        agentId: "test_agent",
        tool: "send_payment",
        params: { amount: 50 },
      });
      expect(result.decision).toBe("allow");
    });

    it("should parse policy from JSON string via auto-detector parsePolicy", () => {
      const json = JSON.stringify({
        id: "pol_json_test",
        name: "JSON Policy",
        version: "1.0.0",
        tool: "read_invoice",
        rules: [
          {
            id: "rule_read_all",
            name: "Allow reading invoices",
            priority: 1,
            effect: "allow",
            reason: "Invoices are safe to read",
            conditions: [],
          },
        ],
      });

      const policy = parsePolicy(json);
      expect(policy.id).toBe("pol_json_test");
      const result = evaluatePolicy(policy, {
        agentId: "bot",
        tool: "read_invoice",
        params: { invoice_id: "inv_123" },
      });
      expect(result.decision).toBe("allow");
    });

    it("should throw a clear error for invalid syntax", () => {
      expect(() => parsePolicyJson("{ invalid json")).toThrow(/Invalid JSON/);
      expect(() => parsePolicyYaml("foo: [unbalanced")).toThrow();
    });
  });

  describe("Security Pass 2: Evaluator Hardening", () => {
    it("MUST require action when policy is action-scoped (deny if missing)", () => {
      const actionScopedPolicy: Policy = {
        id: "pol_action_scoped",
        name: "Action Scoped Policy",
        version: "1.0.0",
        tool: "send_payment",
        action: "wire_transfer",
        rules: [
          {
            id: "rule_allow_wire",
            name: "Allow wire",
            priority: 1,
            effect: "allow",
            reason: "Allowed wire",
            conditions: [],
          },
        ],
      };

      // Request with matching action -> allow
      const allowed = evaluatePolicy(actionScopedPolicy, {
        agentId: "agent_1",
        tool: "send_payment",
        action: "wire_transfer",
        params: {},
      });
      expect(allowed.decision).toBe("allow");

      // Request missing action -> MUST DENY
      const missingAction = evaluatePolicy(actionScopedPolicy, {
        agentId: "agent_1",
        tool: "send_payment",
        params: {},
      });
      expect(missingAction.decision).toBe("deny");
      expect(missingAction.reason).toContain("action");
    });

    it("MUST deny if a parameter referenced by any rule is missing or wrong-typed", () => {
      const typedPolicy: Policy = {
        id: "pol_typed_params",
        name: "Typed Params Policy",
        version: "1.0.0",
        tool: "send_payment",
        paramSchema: {
          amount: "number",
          recipient: "string",
        },
        rules: [
          {
            id: "rule_check_amount",
            name: "Check amount threshold",
            priority: 1,
            effect: "allow",
            reason: "Amount is valid",
            conditions: [
              { field: "amount", operator: "<=", value: 500 },
              { field: "recipient", operator: "==", value: "Acme" },
            ],
          },
        ],
      };

      // Valid params -> allow
      const valid = evaluatePolicy(typedPolicy, {
        agentId: "agent_1",
        tool: "send_payment",
        params: { amount: 200, recipient: "Acme" },
      });
      expect(valid.decision).toBe("allow");

      // Missing referenced param -> MUST DENY
      const missingParam = evaluatePolicy(typedPolicy, {
        agentId: "agent_1",
        tool: "send_payment",
        params: { recipient: "Acme" },
      });
      expect(missingParam.decision).toBe("deny");
      expect(missingParam.reason).toMatch(/missing|invalid|type/i);

      // Wrong-typed param (string instead of number) -> MUST DENY
      const wrongTypeParam = evaluatePolicy(typedPolicy, {
        agentId: "agent_1",
        tool: "send_payment",
        params: { amount: "200", recipient: "Acme" },
      });
      expect(wrongTypeParam.decision).toBe("deny");
      expect(wrongTypeParam.reason).toMatch(/type|invalid/i);
    });

    it("MUST evaluate all matching policies with 'deny wins' semantics", async () => {
      // Import evaluatePolicies
      const { evaluatePolicies } = await import("../engine/evaluator.js");

      const allowPolicy: Policy = {
        id: "pol_allow",
        name: "Allow Policy",
        version: "1.0.0",
        tool: "send_payment",
        rules: [
          {
            id: "rule_allow",
            name: "Allow",
            priority: 1,
            effect: "allow",
            reason: "Authorized by allow policy",
            conditions: [],
          },
        ],
      };

      const denyPolicy: Policy = {
        id: "pol_deny",
        name: "Deny Policy",
        version: "1.0.0",
        tool: "send_payment",
        rules: [
          {
            id: "rule_deny",
            name: "Deny",
            priority: 1,
            effect: "deny",
            reason: "Blocked by security policy",
            conditions: [],
          },
        ],
      };

      const approvalPolicy: Policy = {
        id: "pol_approval",
        name: "Approval Policy",
        version: "1.0.0",
        tool: "send_payment",
        rules: [
          {
            id: "rule_approval",
            name: "Require Approval",
            priority: 1,
            effect: "require_approval",
            reason: "Needs approval",
            conditions: [],
          },
        ],
      };

      const req: ActionRequest = {
        agentId: "agent_1",
        tool: "send_payment",
        params: {},
      };

      // Deny + Allow => Deny wins
      const resDenyWins = evaluatePolicies([allowPolicy, denyPolicy], req);
      expect(resDenyWins.decision).toBe("deny");
      expect(resDenyWins.reason).toContain("Blocked by security policy");

      // Approval + Allow => Require Approval wins
      const resApprovalWins = evaluatePolicies([allowPolicy, approvalPolicy], req);
      expect(resApprovalWins.decision).toBe("require_approval");

      // Allow + Allow => Allow
      const resAllAllow = evaluatePolicies([allowPolicy, allowPolicy], req);
      expect(resAllAllow.decision).toBe("allow");
    });
  });

  describe("Security Pass: Typed param schemas per tool & bypass prevention", () => {
    const policyWithCatchAllAllow: Policy = {
      id: "pol_bypass_test",
      name: "Bypass Prevention Policy",
      version: "1.0.0",
      tool: "send_payment",
      paramSchema: {
        amount: "number",
      },
      rules: [
        {
          id: "rule_deny_large",
          name: "Deny Large Payment",
          priority: 1,
          effect: "deny",
          reason: "Payments over 10,000 are denied",
          conditions: [
            {
              field: "amount",
              operator: ">",
              value: 10000,
            },
          ],
        },
        {
          id: "rule_catch_all_allow",
          name: "Catch-all Allow",
          priority: 10,
          effect: "allow",
          reason: "All other actions allowed",
          conditions: [],
        },
      ],
    };

    it("should allow valid number 5000 via catch-all allow rule", () => {
      const res = evaluatePolicy(policyWithCatchAllAllow, {
        agentId: "agent_test",
        tool: "send_payment",
        params: { amount: 5000 },
      });
      expect(res.decision).toBe("allow");
      expect(res.matchedRule?.id).toBe("rule_catch_all_allow");
    });

    it("should deny string '5000' and NOT fall through to catch-all allow", () => {
      const res = evaluatePolicy(policyWithCatchAllAllow, {
        agentId: "agent_test",
        tool: "send_payment",
        params: { amount: "5000" },
      });
      expect(res.decision).toBe("deny");
      expect(res.matchedRule).toBeUndefined();
      expect(res.reason).toContain("expected type 'number' but got 'string'");
    });

    it("should deny undefined amount and NOT fall through to catch-all allow", () => {
      const res = evaluatePolicy(policyWithCatchAllAllow, {
        agentId: "agent_test",
        tool: "send_payment",
        params: {},
      });
      expect(res.decision).toBe("deny");
      expect(res.matchedRule).toBeUndefined();
      expect(res.reason).toContain("is required by rule schema but missing or null");
    });

    it("should deny null amount and NOT fall through to catch-all allow", () => {
      const res = evaluatePolicy(policyWithCatchAllAllow, {
        agentId: "agent_test",
        tool: "send_payment",
        params: { amount: null },
      });
      expect(res.decision).toBe("deny");
      expect(res.matchedRule).toBeUndefined();
      expect(res.reason).toContain("is required by rule schema but missing or null");
    });

    it("should deny array [5000] and NOT fall through to catch-all allow", () => {
      const res = evaluatePolicy(policyWithCatchAllAllow, {
        agentId: "agent_test",
        tool: "send_payment",
        params: { amount: [5000] },
      });
      expect(res.decision).toBe("deny");
      expect(res.matchedRule).toBeUndefined();
      expect(res.reason).toContain("expected type 'number' but got 'array'");
    });
  });
});
