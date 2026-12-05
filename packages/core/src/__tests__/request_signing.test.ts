import { describe, expect, it } from "vitest";
import {
  generateAgentSigningKeyPair,
  computeRequestBodyHash,
  buildAgentSigningPayload,
  signAgentRequest,
  verifyAgentRequestSignature,
} from "../audit/request_signing.js";

describe("Agent Ed25519 Request Signing", () => {
  const keyPair = generateAgentSigningKeyPair();

  it("successfully signs and verifies a request with raw body", () => {
    const body = JSON.stringify({ tool: "db_write", params: { sql: "UPDATE users SET active=true" } });
    const { signature, timestamp, nonce, bodyHash } = signAgentRequest({
      privateKey: keyPair.privateKey,
      body,
    });

    expect(signature).toHaveLength(128); // 64 bytes in hex
    expect(bodyHash).toBe(computeRequestBodyHash(body));

    const result = verifyAgentRequestSignature({
      publicKey: keyPair.publicKey,
      timestamp,
      nonce,
      bodyHash,
      signature,
    });

    expect(result.valid).toBe(true);
    expect(result.error).toBeUndefined();
  });

  it("detects body tampering when payload hash does not match original body", () => {
    const originalBody = JSON.stringify({ tool: "send_payment", params: { amount: 10 } });
    const tamperedBody = JSON.stringify({ tool: "send_payment", params: { amount: 10000 } });

    const { signature, timestamp, nonce } = signAgentRequest({
      privateKey: keyPair.privateKey,
      body: originalBody,
    });

    // Verifier computes bodyHash from tampered body
    const tamperedHash = computeRequestBodyHash(tamperedBody);

    const result = verifyAgentRequestSignature({
      publicKey: keyPair.publicKey,
      timestamp,
      nonce,
      bodyHash: tamperedHash,
      signature,
    });

    expect(result.valid).toBe(false);
    expect(result.error).toContain("Invalid Ed25519 signature");
  });

  it("detects replay or timestamp modification", () => {
    const body = "{}";
    const { signature, timestamp, nonce, bodyHash } = signAgentRequest({
      privateKey: keyPair.privateKey,
      body,
    });

    // Tampered timestamp
    const alteredTimestamp = new Date(Date.parse(timestamp) + 1000).toISOString();

    const result = verifyAgentRequestSignature({
      publicKey: keyPair.publicKey,
      timestamp: alteredTimestamp,
      nonce,
      bodyHash,
      signature,
    });

    expect(result.valid).toBe(false);
  });

  it("rejects signatures from unauthorized or mismatched key", () => {
    const otherKeyPair = generateAgentSigningKeyPair();
    const body = "{}";

    const { signature, timestamp, nonce, bodyHash } = signAgentRequest({
      privateKey: keyPair.privateKey,
      body,
    });

    const result = verifyAgentRequestSignature({
      publicKey: otherKeyPair.publicKey, // Wrong public key!
      timestamp,
      nonce,
      bodyHash,
      signature,
    });

    expect(result.valid).toBe(false);
  });
});
