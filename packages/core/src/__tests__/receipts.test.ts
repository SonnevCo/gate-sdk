import { describe, expect, it } from "vitest";
import {
  generateReceiptKeyPair,
  createSignedReceipt,
  verifySignedReceipt,
  type SignedReceipt,
} from "../audit/receipts.js";
import { computeParamHash } from "../audit/chain.js";

describe("Signed Receipts (Ed25519 Offline Verifiable)", () => {
  it("should generate a valid Ed25519 keypair", () => {
    const keyPair = generateReceiptKeyPair();
    expect(keyPair.publicKey).toBeDefined();
    expect(keyPair.privateKey).toBeDefined();
    expect(keyPair.publicKey).toContain("BEGIN PUBLIC KEY");
    expect(keyPair.privateKey).toContain("BEGIN PRIVATE KEY");
  });

  it("should create and verify a signed receipt with offline verification", () => {
    const keyPair = generateReceiptKeyPair();
    const params = { amount: 250, recipient: "Vendor Beta" };
    const paramHash = computeParamHash(params);

    const receipt = createSignedReceipt(
      {
        version: "1",
        receiptId: "rcpt_123456",
        actionRequestId: "act_123456",
        orgId: "org_sonnev_01",
        agentId: "agt_finance_01",
        tool: "send_payment",
        action: "execute",
        paramHash,
        decision: "allow",
        reason: "Auto-approved payment under limit",
        timestamp: "2026-10-22T14:00:00Z",
      },
      keyPair.privateKey,
      keyPair.publicKey
    );

    expect(receipt.signature).toBeDefined();
    expect(receipt.publicKey).toBe(keyPair.publicKey);

    // Offline verification without network or database
    const verification = verifySignedReceipt(receipt);
    expect(verification.valid).toBe(true);
    expect(verification.error).toBeUndefined();

    // Verification with matching expected public key
    const verificationWithKey = verifySignedReceipt(receipt, keyPair.publicKey);
    expect(verificationWithKey.valid).toBe(true);
  });

  it("should reject tampered receipts (modified decision, amount, or timestamp)", () => {
    const keyPair = generateReceiptKeyPair();
    const receipt = createSignedReceipt(
      {
        version: "1",
        receiptId: "rcpt_tamper_test",
        actionRequestId: "act_tamper_test",
        orgId: "org_01",
        agentId: "agt_01",
        tool: "delete_database",
        paramHash: computeParamHash({ db: "prod" }),
        decision: "deny",
        reason: "Deletion is forbidden",
        timestamp: "2026-10-22T14:00:00Z",
      },
      keyPair.privateKey,
      keyPair.publicKey
    );

    // Tampering 1: Attacker changes decision from "deny" to "allow"
    const tamperedDecision: SignedReceipt = {
      ...receipt,
      decision: "allow",
    };
    expect(verifySignedReceipt(tamperedDecision).valid).toBe(false);

    // Tampering 2: Attacker changes paramHash
    const tamperedParamHash: SignedReceipt = {
      ...receipt,
      paramHash: "tampered_hash_000000000000000000000000000000000000000000000000000000",
    };
    expect(verifySignedReceipt(tamperedParamHash).valid).toBe(false);

    // Tampering 3: Attacker changes timestamp
    const tamperedTimestamp: SignedReceipt = {
      ...receipt,
      timestamp: "2026-10-23T14:00:00Z",
    };
    expect(verifySignedReceipt(tamperedTimestamp).valid).toBe(false);
  });

  it("should reject receipts signed by an unauthorized key when expectedPublicKey is specified", () => {
    const gatewayKeyPair = generateReceiptKeyPair();
    const rogueKeyPair = generateReceiptKeyPair();

    const rogueReceipt = createSignedReceipt(
      {
        version: "1",
        receiptId: "rcpt_rogue",
        actionRequestId: "act_rogue",
        orgId: "org_01",
        agentId: "agt_01",
        tool: "transfer",
        paramHash: computeParamHash({}),
        decision: "allow",
        reason: "Self-authorized",
        timestamp: "2026-10-22T14:00:00Z",
      },
      rogueKeyPair.privateKey,
      rogueKeyPair.publicKey
    );

    // When verifying against the authorized gateway key, verification MUST fail
    const verification = verifySignedReceipt(rogueReceipt, gatewayKeyPair.publicKey);
    expect(verification.valid).toBe(false);
    expect(verification.error).toContain("Public key mismatch");
  });
});
