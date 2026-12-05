import { createHash } from "crypto";
import type { AuditEventRecord } from "../types/policy.js";

export const GENESIS_HASH =
  "GENESIS_0000000000000000000000000000000000000000000000000000000000000000";

/**
 * Computes canonical SHA-256 hash of action parameters for tamper-proofing approvals.
 */
export function computeParamHash(params: unknown): string {
  return createHash("sha256").update(canonicalJson(params ?? {})).digest("hex");
}

/**
 * Deterministically serializes an object by recursively sorting its keys.
 * Ensures consistent cryptographic hashes across platforms and runtimes.
 */
export function canonicalJson(obj: unknown): string {
  if (obj === null || typeof obj !== "object") {
    return JSON.stringify(obj);
  }

  if (Array.isArray(obj)) {
    return (
      "[" +
      obj
        .map((item) => (item === undefined ? "null" : canonicalJson(item)))
        .join(",") +
      "]"
    );
  }

  const keys = Object.keys(obj as Record<string, unknown>)
    .filter((key) => (obj as Record<string, unknown>)[key] !== undefined)
    .sort();
  const entries = keys.map(
    (key) =>
      `${JSON.stringify(key)}:${canonicalJson((obj as Record<string, unknown>)[key])}`
  );

  return "{" + entries.join(",") + "}";
}

/**
 * Computes the SHA-256 tamper-evident hash for an AuditEvent.
 */
export function calculateEventHash(
  event: Omit<AuditEventRecord, "hash">
): string {
  const payloadToHash = {
    prevEventHash: event.prevEventHash,
    eventId: event.eventId,
    orgId: event.orgId,
    agentId: event.agentId,
    tool: event.tool,
    action: event.action,
    timestamp: event.timestamp,
    decision: event.decision,
    shadow: event.shadow,
    shadowDecision: event.shadowDecision,
    ruleId: event.ruleId,
    ruleName: event.ruleName,
    reason: event.reason,
    params: event.params,
    approverId: event.approverId,
    approverEmail: event.approverEmail,
    approvalNote: event.approvalNote,
    outcome: event.outcome,
  };

  const canonicalString = canonicalJson(payloadToHash);
  return createHash("sha256").update(canonicalString).digest("hex");
}


export interface ChainVerificationResult {
  isValid: boolean;
  brokenIndex?: number;
  error?: string;
  totalEvents: number;
}

/**
 * Verifies the integrity of a sequence of hash-chained audit events.
 * Detects any modified payloads, manipulated timestamps, or broken links.
 */
export function verifyAuditChain(
  events: AuditEventRecord[],
  expectedGenesisHash: string = GENESIS_HASH
): ChainVerificationResult {
  if (!events || events.length === 0) {
    return { isValid: true, totalEvents: 0 };
  }

  for (let i = 0; i < events.length; i++) {
    const current = events[i]!;

    // Check link to previous event
    if (i === 0) {
      if (current.prevEventHash !== expectedGenesisHash) {
        return {
          isValid: false,
          brokenIndex: 0,
          error: `Genesis event link broken. Expected ${expectedGenesisHash}, received ${current.prevEventHash}`,
          totalEvents: events.length,
        };
      }
    } else {
      const prev = events[i - 1]!;
      if (current.prevEventHash !== prev.hash) {
        return {
          isValid: false,
          brokenIndex: i,
          error: `Chain broken at index ${i}: prevEventHash (${current.prevEventHash}) does not match previous event hash (${prev.hash})`,
          totalEvents: events.length,
        };
      }
    }

    // Verify cryptographic hash of the current event itself
    const computedHash = calculateEventHash(current);
    if (computedHash !== current.hash) {
      return {
        isValid: false,
        brokenIndex: i,
        error: `Payload tampering detected at index ${i}: stored hash (${current.hash}) does not match computed hash (${computedHash})`,
        totalEvents: events.length,
      };
    }
  }

  return {
    isValid: true,
    totalEvents: events.length,
  };
}

/**
 * Exports audit events as formatted JSON.
 */
export function exportAuditLogToJson(events: AuditEventRecord[]): string {
  return JSON.stringify(events, null, 2);
}

/**
 * Exports audit events as RFC 4180-compliant CSV.
 */
export function exportAuditLogToCsv(events: AuditEventRecord[]): string {
  const headers = [
    "eventId",
    "timestamp",
    "orgId",
    "agentId",
    "tool",
    "action",
    "decision",
    "ruleId",
    "ruleName",
    "reason",
    "approverId",
    "outcomeStatus",
    "prevEventHash",
    "hash",
  ];

  const rows = events.map((e) => {
    return [
      escapeCsvField(e.eventId),
      escapeCsvField(e.timestamp),
      escapeCsvField(e.orgId),
      escapeCsvField(e.agentId),
      escapeCsvField(e.tool),
      escapeCsvField(e.action || ""),
      escapeCsvField(e.decision),
      escapeCsvField(e.ruleId || ""),
      escapeCsvField(e.ruleName || ""),
      escapeCsvField(e.reason),
      escapeCsvField(e.approverId || ""),
      escapeCsvField(e.outcome?.status || ""),
      escapeCsvField(e.prevEventHash),
      escapeCsvField(e.hash),
    ].join(",");
  });

  return [headers.join(","), ...rows].join("\n");
}

function escapeCsvField(val: unknown): string {
  if (val === null || val === undefined) return '""';
  let str = String(val);
  if (str.length > 0 && ["=", "+", "-", "@"].includes(str.charAt(0))) {
    str = "'" + str;
  }
  return `"${str.replace(/"/g, '""')}"`;
}
