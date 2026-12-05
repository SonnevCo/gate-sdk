import fs from "fs";
import path from "path";
import yaml from "yaml";
import {
  parsePolicy,
  simulatePolicy,
  type Policy,
  type SimulationAction,
} from "@sonnevhq/core";

export interface PolicyTestOptions {
  policyPath?: string;
  samplePath?: string;
  replayCount?: number;
  json?: boolean;
}

export async function runPolicyTest(options: PolicyTestOptions): Promise<{ exitCode: number; output?: string }> {
  if (!options.policyPath) {
    console.error("Error: --policy <path> is required");
    console.error("Usage: gate policy test --policy <path> [--sample <file> | --replay <N>] [--json]");
    return { exitCode: 1 };
  }

  const resolvedPolicyPath = path.resolve(process.cwd(), options.policyPath);
  if (!fs.existsSync(resolvedPolicyPath)) {
    console.error(`Error: Policy file not found at ${resolvedPolicyPath}`);
    return { exitCode: 1 };
  }

  const policyContent = fs.readFileSync(resolvedPolicyPath, "utf-8");
  let draftPolicy: Policy;
  try {
    draftPolicy = parsePolicy(policyContent);
  } catch (err: any) {
    console.error(`Error: Failed to parse policy at ${options.policyPath}: ${err.message}`);
    return { exitCode: 1 };
  }

  const actions: SimulationAction[] = [];

  // 1. Load sample actions if provided
  if (options.samplePath) {
    const resolvedSamplePath = path.resolve(process.cwd(), options.samplePath);
    if (!fs.existsSync(resolvedSamplePath)) {
      console.error(`Error: Sample actions file not found at ${resolvedSamplePath}`);
      return { exitCode: 1 };
    }
    const sampleContent = fs.readFileSync(resolvedSamplePath, "utf-8");
    try {
      const parsed = resolvedSamplePath.endsWith(".yaml") || resolvedSamplePath.endsWith(".yml")
        ? yaml.parse(sampleContent)
        : JSON.parse(sampleContent);
      if (Array.isArray(parsed)) {
        actions.push(...parsed);
      } else if (parsed && Array.isArray(parsed.actions)) {
        actions.push(...parsed.actions);
      } else {
        console.error("Error: Sample actions file must contain a JSON or YAML array of action objects");
        return { exitCode: 1 };
      }
    } catch (err: any) {
      console.error(`Error parsing sample actions: ${err.message}`);
      return { exitCode: 1 };
    }
  }

  // 2. If replay requested and API key / URL available, call hosted simulator
  if (options.replayCount && options.replayCount > 0) {
    const gatewayUrl = process.env.GATE_GATEWAY_URL || process.env.SONNEV_GATE_URL || "https://gate.sonnev.com";
    const apiKey = process.env.SONNEV_GATE_API_KEY || process.env.GATE_API_KEY;

    if (apiKey) {
      try {
        const res = await fetch(`${gatewayUrl}/api/v1/policies/simulate`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            draftPolicy,
            replayAuditCount: options.replayCount,
            sampleActions: actions,
          }),
        });

        if (res.ok) {
          const data = await res.json();
          if (options.json) {
            console.log(JSON.stringify(data, null, 2));
          } else {
            printTerminalReport(data.summary, data.results, draftPolicy);
          }
          return { exitCode: 0 };
        }
      } catch (networkErr: any) {
        console.warn(`[gate policy test] Gateway replay connection failed (${networkErr.message}). Falling back to local synthesis.`);
      }
    }
  }

  // 3. Fallback: synthesize boundary sample actions from policy rules if none loaded
  if (actions.length === 0) {
    actions.push({
      tool: draftPolicy.tool,
      action: draftPolicy.action || undefined,
      params: { amount: 100 },
      originalDecision: "allow",
    });
    actions.push({
      tool: draftPolicy.tool,
      action: draftPolicy.action || undefined,
      params: { amount: 1500 },
      originalDecision: "allow",
    });
    actions.push({
      tool: draftPolicy.tool,
      action: draftPolicy.action || undefined,
      params: { amount: 100000 },
      originalDecision: "require_approval",
    });
  }

  // 4. Local pure in-process simulation
  const report = simulatePolicy({
    draftPolicy,
    actions,
  });

  if (options.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printTerminalReport(report.summary, report.results, draftPolicy);
  }

  return { exitCode: 0 };
}

function printTerminalReport(summary: any, results: any[], policy: Policy) {
  console.log("\n========================================================");
  console.log(` GATE POLICY SIMULATOR — ${policy.name} (${policy.id})`);
  console.log("========================================================");
  console.log(`Tool: ${policy.tool} | Rules Evaluated: ${policy.rules.length}`);
  console.log(`Total Actions: ${summary.totalActions} | Same: ${summary.same} | Diffs: ${summary.changed}`);
  console.log(`Draft Decisions -> Allow: ${summary.draftDecisions.allow} | Deny: ${summary.draftDecisions.deny} | Approval: ${summary.draftDecisions.require_approval}`);
  console.log("--------------------------------------------------------");

  for (const r of results) {
    const diffTag = r.diff === "changed" ? "[DIFF]" : "[SAME]";
    const baseline = r.activeDecision ? ` (was: ${r.activeDecision})` : "";
    const ruleInfo = r.draftMatchedRule ? `[${r.draftMatchedRule.id}: ${r.draftMatchedRule.name}]` : "[Default-Deny]";
    console.log(`${diffTag} Action: ${r.actionId} -> ${r.draftDecision.toUpperCase()}${baseline}`);
    console.log(`       Params: ${JSON.stringify(r.params)}`);
    console.log(`       Rule: ${ruleInfo} — ${r.draftReason}`);
  }
  console.log("========================================================\n");
}

