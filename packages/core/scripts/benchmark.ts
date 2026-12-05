/**
 * Reproducible Policy Engine Benchmark Script for Sonnev Gate
 *
 * Measures deterministic in-process rule evaluation performance across 10, 100, and 1,000 rules.
 * Reports p50, p95, p99 latency in microseconds and operations per second.
 *
 * Usage:
 *   pnpm --filter @sonnevhq/core exec tsx scripts/benchmark.ts
 */

import { evaluatePolicy, type ActionRequest, type Policy, type Rule } from "../src/index.js";

function generateBenchmarkPolicy(ruleCount: number): Policy {
  const rules: Rule[] = [];

  for (let i = 1; i <= ruleCount; i++) {
    // Only the last rule will match to test worst-case linear scan through all rules
    const isLast = i === ruleCount;
    rules.push({
      id: `rule_bench_${i}`,
      name: `Benchmark Condition Rule ${i}`,
      priority: i,
      effect: isLast ? "allow" : "deny",
      reason: isLast ? "Benchmark target match" : `Unmatched condition ${i}`,
      conditions: [
        {
          field: "benchmark_id",
          operator: "==",
          value: isLast ? 999999 : i,
        },
      ],
    });
  }

  return {
    id: `pol_bench_${ruleCount}`,
    name: `Benchmark Policy with ${ruleCount} rules`,
    version: "1.0.0",
    tool: "benchmark_tool",
    rules,
  };
}

function runBenchmarkForSize(ruleCount: number, iterations = 10000) {
  const policy = generateBenchmarkPolicy(ruleCount);
  const action: ActionRequest = {
    agentId: "agt_bench",
    tool: "benchmark_tool",
    params: {
      benchmark_id: 999999,
      amount: 42,
      meta: { timestamp: Date.now() },
    },
  };

  // Warmup JIT compiler
  for (let w = 0; w < 1000; w++) {
    evaluatePolicy(policy, action);
  }

  const latenciesNs: number[] = new Array(iterations);

  const totalStart = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) {
    const start = process.hrtime.bigint();
    evaluatePolicy(policy, action);
    const end = process.hrtime.bigint();
    latenciesNs[i] = Number(end - start);
  }
  const totalEnd = process.hrtime.bigint();

  latenciesNs.sort((a, b) => a - b);

  const totalNs = Number(totalEnd - totalStart);
  const totalSec = totalNs / 1_000_000_000;
  const opsPerSec = Math.round(iterations / totalSec);

  const p50Ns = latenciesNs[Math.floor(iterations * 0.5)]!;
  const p95Ns = latenciesNs[Math.floor(iterations * 0.95)]!;
  const p99Ns = latenciesNs[Math.floor(iterations * 0.99)]!;
  const meanNs = latenciesNs.reduce((a, b) => a + b, 0) / iterations;

  const nsToUs = (ns: number) => (ns / 1000).toFixed(2);
  const nsToMs = (ns: number) => (ns / 1_000_000).toFixed(4);

  console.log(`\n------------------------------------------------------------`);
  console.log(` BENCHMARK: ${ruleCount} RULES (Worst-case scan, ${iterations.toLocaleString()} iterations)`);
  console.log(`------------------------------------------------------------`);
  console.log(`Throughput:  ${opsPerSec.toLocaleString()} ops/sec`);
  console.log(`Mean:        ${nsToUs(meanNs)} µs (${nsToMs(meanNs)} ms)`);
  console.log(`p50 (median):${nsToUs(p50Ns)} µs (${nsToMs(p50Ns)} ms)`);
  console.log(`p95:         ${nsToUs(p95Ns)} µs (${nsToMs(p95Ns)} ms)`);
  console.log(`p99:         ${nsToUs(p99Ns)} µs (${nsToMs(p99Ns)} ms)`);
}

function main() {
  console.log("============================================================");
  console.log(" SONNEV GATE — In-Process Policy Engine Micro-Benchmark");
  console.log("============================================================");
  console.log("Environment: Local Node.js execution without network overhead");
  console.log("Note: Hosted Gateway network requests incur real network latency");
  console.log("      (local in-process = sub-millisecond, hosted = standard client-to-edge network latency)");

  runBenchmarkForSize(10, 20000);
  runBenchmarkForSize(100, 10000);
  runBenchmarkForSize(1000, 5000);

  console.log("\n============================================================\n");
}

main();
