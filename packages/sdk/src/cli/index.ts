#!/usr/bin/env node

import { runPolicyTest } from "./policy-test.js";
import { runDoctor } from "./doctor.js";

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === "--help" || command === "-h") {
    printHelp();
    process.exit(0);
  }

  if (command === "policy") {
    const subCommand = args[1];
    if (subCommand === "test") {
      let policyPath: string | undefined;
      let samplePath: string | undefined;
      let replayCount: number | undefined;
      let json = false;

      for (let i = 2; i < args.length; i++) {
        const arg = args[i];
        if (arg === "--policy" && i + 1 < args.length) {
          policyPath = args[++i];
        } else if (arg === "--sample" && i + 1 < args.length) {
          samplePath = args[++i];
        } else if (arg === "--replay" && i + 1 < args.length) {
          const countStr = args[++i];
          if (countStr) {
            replayCount = parseInt(countStr, 10);
          }
        } else if (arg === "--json") {
          json = true;
        }
      }

      const res = await runPolicyTest({
        policyPath,
        samplePath,
        replayCount,
        json,
      });
      process.exit(res.exitCode);
    } else {
      console.error(`Unknown policy command: ${subCommand}. Did you mean 'gate policy test'?`);
      process.exit(1);
    }
  }

  if (command === "doctor") {
    let scanPath = process.cwd();
    let json = false;
    let initShadow = false;

    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--json") {
        json = true;
      } else if (args[i] === "--init") {
        initShadow = true;
      } else if (!args[i]?.startsWith("-")) {
        scanPath = args[i]!;
      }
    }

    const res = await runDoctor({
      targetDir: scanPath,
      json,
      initShadow,
    });
    process.exit(res.exitCode);
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exit(1);
}

function printHelp() {
  console.log(`
SONNEV Gate Governance CLI (@sonnevhq/gate)

Usage:
  gate policy test --policy <path> [--sample <file> | --replay <N>] [--json]
  gate doctor [path] [--json] [--init]

Commands:
  policy test    Evaluate draft policy against sample actions or past audit replay
  doctor         Static scanner for agent tool governance, leak risks, and SQL blocks

Options:
  --help, -h     Show this help message
`);
}

main().catch((err) => {
  console.error("CLI Execution Error:", err);
  process.exit(1);
});
