import { describe, expect, it } from "vitest";
import {
  calculateEventHash,
  exportAuditLogToCsv,
  exportAuditLogToJson,
  GENESIS_HASH,
  verifyAuditChain,
} from "../audit/chain.js";
import type { AuditEventRecord } from "../types/policy.js";

describe("Cryptographic Audit Chain", () => {
  function createTestEvent(
    index: number,
    prevHash: string,
    overrides: Partial<AuditEventRecord> = {}
  ): AuditEventRecord {
    const raw = {
      prevEventHash: prevHash,
      eventId: `evt_${index.toString().padStart(4, "0")}`,
      orgId: "org_sonnev_01",
      agentId: "agent_finance_ops",
      tool: "send_payment",
      action: "execute",
      timestamp: new Date(1700000000000 + index * 60000).toISOString(),
      decision: "allow" as const,
      ruleId: "rule_low_val",
      ruleName: "Low value auto-allow",
      reason: "Payment under threshold",
      params: { amount: 100 * index },
      ...overrides,
    };

    const hash = calculateEventHash(raw);
    return { ...raw, hash };
  }

  it("should create a valid chain linked to GENESIS_HASH", () => {
    const evt1 = createTestEvent(1, GENESIS_HASH);
    const evt2 = createTestEvent(2, evt1.hash);
    const evt3 = createTestEvent(3, evt2.hash);

    const chain = [evt1, evt2, evt3];
    const verification = verifyAuditChain(chain);

    expect(verification.isValid).toBe(true);
    expect(verification.totalEvents).toBe(3);
    expect(verification.brokenIndex).toBeUndefined();
  });

  it("should detect tampering when an event payload is modified", () => {
    const evt1 = createTestEvent(1, GENESIS_HASH);
    const evt2 = createTestEvent(2, evt1.hash);
    const evt3 = createTestEvent(3, evt2.hash);

    // Attacker modifies payment amount in event 2 without recalculating hash
    const tamperedEvt2 = {
      ...evt2,
      params: { amount: 9999999 }, // tampered!
    };

    const chain = [evt1, tamperedEvt2, evt3];
    const verification = verifyAuditChain(chain);

    expect(verification.isValid).toBe(false);
    expect(verification.brokenIndex).toBe(1);
    expect(verification.error).toContain("Payload tampering detected at index 1");
  });

  it("should detect tampering when an attacker rewrites an intermediate hash", () => {
    const evt1 = createTestEvent(1, GENESIS_HASH);
    const evt2 = createTestEvent(2, evt1.hash);
    // Attacker modifies evt2 and recalculates evt2.hash, but evt3 still links to old hash
    const tamperedEvt2 = {
      ...evt2,
      decision: "deny" as const,
    };
    tamperedEvt2.hash = calculateEventHash(tamperedEvt2);

    const evt3 = createTestEvent(3, evt2.hash); // still links to original evt2.hash

    const chain = [evt1, tamperedEvt2, evt3];
    const verification = verifyAuditChain(chain);

    expect(verification.isValid).toBe(false);
    expect(verification.brokenIndex).toBe(2);
    expect(verification.error).toContain("Chain broken at index 2");
  });

  it("should detect invalid genesis hash link", () => {
    const fakeGenesis = "INVALID_GENESIS_LINK";
    const evt1 = createTestEvent(1, fakeGenesis);

    const verification = verifyAuditChain([evt1]);
    expect(verification.isValid).toBe(false);
    expect(verification.brokenIndex).toBe(0);
    expect(verification.error).toContain("Genesis event link broken");
  });

  it("should export audit logs to JSON and CSV", () => {
    const evt1 = createTestEvent(1, GENESIS_HASH);
    const evt2 = createTestEvent(2, evt1.hash);
    const chain = [evt1, evt2];

    const json = exportAuditLogToJson(chain);
    expect(json).toContain("evt_0001");
    expect(JSON.parse(json)).toHaveLength(2);

    const csv = exportAuditLogToCsv(chain);
    expect(csv).toContain("eventId,timestamp,orgId");
    expect(csv).toContain("evt_0001");
    expect(csv).toContain("evt_0002");
  });
});
