import fs from "fs";
import path from "path";
import { scanProject, type DoctorReport } from "../doctor/scanner.js";

export interface DoctorOptions {
  targetDir: string;
  json?: boolean;
  initShadow?: boolean;
}

export async function runDoctor(options: DoctorOptions): Promise<{ exitCode: number; report: DoctorReport }> {
  const resolvedDir = path.resolve(process.cwd(), options.targetDir);

  if (!fs.existsSync(resolvedDir)) {
    console.error(`Error: Target directory does not exist: ${resolvedDir}`);
    process.exit(1);
  }

  const report = scanProject(resolvedDir);

  // Handle --init: Generate starter configuration & shadow policy
  if (options.initShadow) {
    const configPath = path.join(resolvedDir, "gate.config.json");
    const policyPath = path.join(resolvedDir, "gate-policy.json");

    const starterConfig = {
      mode: "shadow",
      gatewayUrl: "https://gate.sonnev.com",
      discoveredTools: report.tools.map((t) => t.name),
      createdAt: new Date().toISOString(),
    };

    const starterPolicy = {
      id: `pol_starter_${Date.now()}`,
      name: "Discovered Tools Starter Policy",
      mode: "shadow",
      version: "1.0.0",
      tool: "*",
      rules: [
        {
          id: "rule_audit_all_shadow",
          name: "Observe all tool calls in shadow mode",
          priority: 100,
          effect: "allow",
          reason: "Shadow mode baseline observation",
          conditions: [],
        },
      ],
    };

    fs.writeFileSync(configPath, JSON.stringify(starterConfig, null, 2));
    fs.writeFileSync(policyPath, JSON.stringify(starterPolicy, null, 2));

    if (!options.json) {
      console.log(`\nGenerated shadow configuration:`);
      console.log(`- ${path.relative(process.cwd(), configPath)}`);
      console.log(`- ${path.relative(process.cwd(), policyPath)}`);
    }
  }

  if (options.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printTerminalDoctorReport(report, resolvedDir);
  }

  const hasHighSeverity = report.findings.some((f) => f.severity === "HIGH");
  return { exitCode: hasHighSeverity ? 1 : 0, report };
}

function printTerminalDoctorReport(report: DoctorReport, targetDir: string) {
  console.log("\n========================================================");
  console.log(" SONNEV GATE DOCTOR — Agent Governance Health Report");
  console.log("========================================================");
  console.log(`Target: ${targetDir}`);
  console.log(
    `Frameworks Detected: ${
      report.detectedFrameworks.length > 0 ? report.detectedFrameworks.join(", ") : "Generic / Custom"
    }`
  );
  console.log("--------------------------------------------------------");
  console.log(
    `Governance Coverage: ${report.governanceCoverage.governedTools}/${report.governanceCoverage.totalTools} tools governed (${report.governanceCoverage.percentage}%)`
  );
  console.log(`Note: ${report.governanceCoverage.limitationNote}`);
  console.log("--------------------------------------------------------");

  if (report.findings.length === 0) {
    console.log("All discovered tools are governed. No exposed secrets or destructive SQL detected.");
  } else {
    const high = report.findings.filter((f) => f.severity === "HIGH");
    const medium = report.findings.filter((f) => f.severity === "MEDIUM");
    const low = report.findings.filter((f) => f.severity === "LOW");

    if (high.length > 0) {
      console.log(`\n[HIGH SEVERITY FINDINGS] (${high.length})`);
      for (const h of high) {
        console.log(`  ! [${h.category.toUpperCase()}] ${h.message}`);
      }
    }

    if (medium.length > 0) {
      console.log(`\n[MEDIUM SEVERITY FINDINGS] (${medium.length})`);
      for (const m of medium) {
        console.log(`  * [${m.category.toUpperCase()}] ${m.message}`);
      }
    }

    if (low.length > 0) {
      console.log(`\n[LOW SEVERITY FINDINGS] (${low.length})`);
      for (const l of low) {
        console.log(`  - [${l.category.toUpperCase()}] ${l.message}`);
      }
    }
  }

  console.log("\n========================================================\n");
}
