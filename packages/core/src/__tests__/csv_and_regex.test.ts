import { describe, it, expect } from "vitest";
import { exportAuditLogToCsv, GENESIS_HASH, AuditEventRecord } from "../audit/chain";
import { compareValues } from "../engine/evaluator";

describe("Security Pass 2 - Item 10: CSV Export & Regex Capping", () => {
  describe("CSV Export Formula Sanitization and Field Quoting", () => {
    it("should quote every field and prefix formula injection characters (=, +, -, @) with '", () => {
      const maliciousEvent: AuditEventRecord = {
        eventId: "=cmd|' /C calc'!A0",
        timestamp: "+2026-10-20T12:00:00Z",
        orgId: "-org_123",
        agentId: "@agent_exec",
        tool: "shell",
        action: '=1+1',
        decision: "deny",
        ruleId: "+rule_calc",
        ruleName: '-Danger Rule "Injected"',
        reason: "@Dangerous formula reason",
        approverId: "=admin",
        outcome: {
          status: "+success",
          executedAt: "2026-10-20T12:00:01Z",
        },
        prevEventHash: GENESIS_HASH,
        hash: "abc123hash",
      };

      const csv = exportAuditLogToCsv([maliciousEvent]);
      const lines = csv.split("\n");
      expect(lines.length).toBe(2);

      const row = lines[1]!;
      // Split row respecting CSV quotes, or check fields
      expect(row).toContain(`"'=cmd|' /C calc'!A0"`);
      expect(row).toContain(`"'+2026-10-20T12:00:00Z"`);
      expect(row).toContain(`"'-org_123"`);
      expect(row).toContain(`"'@agent_exec"`);
      expect(row).toContain(`"'=1+1"`);
      expect(row).toContain(`"'-Danger Rule ""Injected"""`);
      expect(row).toContain(`"'@Dangerous formula reason"`);
      expect(row).toContain(`"'=admin"`);
      expect(row).toContain(`"'+success"`);
      expect(row).toContain(`"${GENESIS_HASH}"`);
      expect(row).toContain(`"abc123hash"`);

      // Verify that every value in the line is quoted
      // If we parse with regex matching quoted strings:
      const matches = row.match(/"([^"]|"")*"/g);
      expect(matches).not.toBeNull();
      expect(matches?.length).toBe(14); // 14 columns
    });
  });

  describe("Regex Evaluator Capping (ReDoS protection)", () => {
    it("should return false if regex pattern length exceeds 256 characters", () => {
      const longPattern = "a".repeat(257);
      const input = "aaaaa";
      const result = compareValues(input, "regex", longPattern);
      expect(result).toBe(false);
    });

    it("should return false if input string length exceeds 4096 characters", () => {
      const pattern = "^[a-z]+$";
      const longInput = "a".repeat(4097);
      const result = compareValues(longInput, "regex", pattern);
      expect(result).toBe(false);
    });

    it("should allow matching when within bounds (<= 256 pattern, <= 4096 string)", () => {
      const pattern = "^[a-z0-9_]+$";
      const input = "valid_input_123";
      expect(compareValues(input, "regex", pattern)).toBe(true);
      expect(compareValues("INVALID!", "regex", pattern)).toBe(false);
    });
  });
});
