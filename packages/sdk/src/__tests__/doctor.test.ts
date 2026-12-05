import { describe, expect, it, afterAll, beforeAll } from "vitest";
import fs from "fs";
import path from "path";
import os from "os";
import { scanProject } from "../doctor/scanner.js";
import { runDoctor } from "../cli/doctor.js";

describe("gate doctor CLI & Static Scanner (Wave 1 Pillar 6)", () => {
  const tempFixtureDir = path.join(os.tmpdir(), `gate-doctor-fixture-${Date.now()}`);

  beforeAll(() => {
    fs.mkdirSync(tempFixtureDir, { recursive: true });

    // Create fixture agent project with:
    // 1 governed tool, 2 ungoverned tools, 1 exposed-looking token, 1 raw SQL DROP statement
    const agentCode = `
import { tool } from "@langchain/core";
import { gate } from "@sonnevhq/gate";

// 1. Governed tool (wrapped with gate.wrap)
export const transferFunds = tool({
  name: "transfer_funds",
  execute: gate.wrap(async (params: any) => {
    return { status: "transferred" };
  }),
});

// 2. Ungoverned tool with network fetch
export const fetchMarketData = tool({
  name: "fetch_market_data",
  execute: async (params: any) => {
    return await fetch("https://api.market.example/v1/ticker");
  },
});

// 3. Ungoverned tool (read-only)
export const calculateTax = tool({
  name: "calculate_tax",
  execute: async (params: any) => {
    return { tax: params.amount * 0.1 };
  },
});

// Exposed-looking hardcoded secret token (Pattern: Anthropic API Key)
const ANTHROPIC_SECRET_KEY = "sk-ant-live9876543210abcdefghijklmnop";

// Destructive raw SQL statement
export async function cleanupOldTables(db: any) {
  const query = "DROP TABLE legacy_user_audit_log CASCADE;";
  return await db.execute(query);
}
`;

    const packageJson = {
      name: "fixture-ai-agent",
      version: "1.0.0",
      dependencies: {
        "@langchain/core": "^0.3.0",
        "@sonnevhq/gate": "^0.1.1",
      },
    };

    fs.writeFileSync(path.join(tempFixtureDir, "agent.ts"), agentCode, "utf-8");
    fs.writeFileSync(path.join(tempFixtureDir, "package.json"), JSON.stringify(packageJson, null, 2), "utf-8");
  });

  afterAll(() => {
    try {
      fs.rmSync(tempFixtureDir, { recursive: true, force: true });
    } catch { }
  });

  it("accurately classifies 1 governed tool, 2 ungoverned tools, and calculates 33% coverage", () => {
    const report = scanProject(tempFixtureDir);

    expect(report.detectedFrameworks).toContain("LangChain");

    expect(report.tools).toHaveLength(3);
    const governed = report.tools.filter((t) => t.isGoverned);
    const ungoverned = report.tools.filter((t) => !t.isGoverned);

    expect(governed).toHaveLength(1);
    expect(governed[0]?.name).toBe("transfer_funds");

    expect(ungoverned).toHaveLength(2);
    expect(ungoverned.map((t) => t.name)).toContain("fetch_market_data");
    expect(ungoverned.map((t) => t.name)).toContain("calculate_tax");

    // Coverage percentage: 1/3 = 33%
    expect(report.governanceCoverage.totalTools).toBe(3);
    expect(report.governanceCoverage.governedTools).toBe(1);
    expect(report.governanceCoverage.percentage).toBe(33);

    // Honest limitation caveat
    expect(report.governanceCoverage.limitationNote).toBe(
      "Static analysis may miss dynamically-constructed tools or indirect wrapping."
    );
  });

  it("flags exposed secret and destructive SQL without ever leaking the secret value", () => {
    const report = scanProject(tempFixtureDir);

    // 1. Exposed secret finding
    const secretFinding = report.findings.find((f) => f.category === "exposed_secret");
    expect(secretFinding).toBeDefined();
    expect(secretFinding?.severity).toBe("HIGH");
    expect(secretFinding?.message).toContain("detected Anthropic API Key at agent.ts:");

    // CRITICAL SECURITY INVARIANT: NEVER print or leak token values!
    const jsonOutput = JSON.stringify(report);
    expect(jsonOutput).not.toContain("live9876543210abcdefghijklmnop");
    expect(jsonOutput).not.toContain("sk-ant-live");

    // 2. Destructive SQL finding
    const sqlFinding = report.findings.find((f) => f.category === "destructive_sql");
    expect(sqlFinding).toBeDefined();
    expect(sqlFinding?.severity).toBe("HIGH");
    expect(sqlFinding?.message).toContain("Destructive SQL statement detected at agent.ts:");

    // 3. Ungoverned tool findings
    const ungovernedFindings = report.findings.filter((f) => f.category === "ungoverned_tool");
    expect(ungovernedFindings).toHaveLength(2);
  });

  it("generates starter shadow policy and config when --init flag is passed", async () => {
    const { exitCode, report } = await runDoctor({
      targetDir: tempFixtureDir,
      json: true,
      initShadow: true,
    });

    expect(report.governanceCoverage.percentage).toBe(33);

    const configPath = path.join(tempFixtureDir, "gate.config.json");
    const policyPath = path.join(tempFixtureDir, "gate-policy.json");

    expect(fs.existsSync(configPath)).toBe(true);
    expect(fs.existsSync(policyPath)).toBe(true);

    const config = JSON.parse(fs.readFileSync(configPath, "utf-8"));
    expect(config.mode).toBe("shadow");
    expect(config.discoveredTools).toContain("transfer_funds");
    expect(config.discoveredTools).toContain("fetch_market_data");

    const policy = JSON.parse(fs.readFileSync(policyPath, "utf-8"));
    expect(policy.mode).toBe("shadow");
    expect(policy.rules).toHaveLength(1);
    expect(policy.rules[0].effect).toBe("allow");
  });
});
