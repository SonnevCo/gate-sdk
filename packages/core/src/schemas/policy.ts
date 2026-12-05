import { z } from "zod";

export const effectSchema = z.enum(["allow", "require_approval", "deny"]);

export const conditionOperatorSchema = z.enum([
  "==",
  "!=",
  "<",
  "<=",
  ">",
  ">=",
  "in",
  "not_in",
  "contains",
  "starts_with",
  "ends_with",
  "regex",
  "exists",
  "not_exists",
]);

export const leafConditionSchema = z.object({
  field: z.string().min(1, "Condition field cannot be empty"),
  operator: conditionOperatorSchema,
  value: z.unknown().optional(),
});

export type LeafConditionSchemaType = z.infer<typeof leafConditionSchema>;

// Recursive schema for logical conditions (and / or / not)
export const conditionSchema: z.ZodType<any> = z.lazy(() =>
  z.union([
    leafConditionSchema,
    z.object({
      and: z.array(conditionSchema).optional(),
      or: z.array(conditionSchema).optional(),
      not: conditionSchema.optional(),
    }),
  ])
);

export const ruleSchema = z.object({
  id: z.string().min(1, "Rule ID is required"),
  name: z.string().min(1, "Rule name is required"),
  description: z.string().optional(),
  priority: z.number().int().min(1, "Priority must be an integer >= 1"),
  conditions: z.union([
    z.array(conditionSchema),
    z.object({
      and: z.array(conditionSchema).optional(),
      or: z.array(conditionSchema).optional(),
      not: conditionSchema.optional(),
    }),
  ]),
  effect: effectSchema,
  reason: z.string().min(1, "Rule explanation reason is required"),
});

export const policySchema = z.object({
  id: z.string().min(1, "Policy ID is required"),
  name: z.string().min(1, "Policy name is required"),
  description: z.string().optional(),
  version: z.string().default("1.0.0"),
  agentId: z.string().optional(),
  tool: z.string().min(1, "Tool name is required (or '*' for wildcard)"),
  action: z.string().optional(),
  mode: z.enum(["enforce", "shadow"]).default("enforce"),
  paramSchema: z
    .record(z.enum(["string", "number", "boolean", "array", "object"]))
    .optional(),
  sensitiveParams: z.array(z.string()).default([]),
  rules: z.array(ruleSchema).default([]),
});

export const actionRequestSchema = z.object({
  agentId: z.string().min(1, "Agent ID is required"),
  tool: z.string().min(1, "Tool name is required"),
  action: z.string().optional(),
  params: z.record(z.unknown()).default({}),
});

