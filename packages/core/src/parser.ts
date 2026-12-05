import YAML from "yaml";
import { policySchema } from "./schemas/policy.js";
import type { Policy } from "./types/policy.js";

/**
 * Parses and validates a policy definition from a raw JSON string.
 */
export function parsePolicyJson(jsonString: string): Policy {
  try {
    const raw = JSON.parse(jsonString);
    return policySchema.parse(raw) as Policy;
  } catch (error) {
    if (error instanceof SyntaxError) {
      throw new Error(`Invalid JSON syntax in policy: ${error.message}`);
    }
    throw error;
  }
}

/**
 * Parses and validates a policy definition from a raw YAML string.
 */
export function parsePolicyYaml(yamlString: string): Policy {
  try {
    const raw = YAML.parse(yamlString);
    if (!raw || typeof raw !== "object") {
      throw new Error("YAML policy document must parse into an object");
    }
    return policySchema.parse(raw) as Policy;
  } catch (error: any) {
    if (error?.name === "YAMLParseError") {
      throw new Error(`Invalid YAML syntax in policy: ${error.message}`);
    }
    throw error;
  }
}

/**
 * Auto-detects whether the input is JSON or YAML and parses into a validated Policy.
 */
export function parsePolicy(content: string): Policy {
  const trimmed = content.trim();
  if (trimmed.startsWith("{")) {
    return parsePolicyJson(trimmed);
  }
  return parsePolicyYaml(trimmed);
}
