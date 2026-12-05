import { generateKeyPairSync, sign, verify } from "crypto";
import type { Effect } from "../types/policy.js";
import { canonicalJson } from "./chain.js";

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export interface SignedReceiptPayload {
  version: "1";
  receiptId: string;
  actionRequestId: string;
  orgId: string;
  agentId: string;
  tool: string;
  action?: string;
  paramHash: string; // SHA-256 of canonical params
  decision: Effect;
  shadowMode?: boolean;
  shadowDecision?: Effect;
  ruleId?: string;
  reason: string;
  timestamp: string;
  issuedAt: string;
}

export interface SignedReceipt extends SignedReceiptPayload {
  publicKey: string; // Ed25519 SPKI PEM encoded public key
  signature: string; // Hex-encoded Ed25519 signature
}

/**
 * Generates an Ed25519 keypair for offline receipt issuance and verification.
 */
export function generateReceiptKeyPair(): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: {
      type: "spki",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
    },
  });

  return {
    publicKey: publicKey.toString(),
    privateKey: privateKey.toString(),
  };
}

/**
 * Issues a cryptographically signed Ed25519 receipt for an authorized/checked action.
 */
export function createSignedReceipt(
  input: Omit<SignedReceiptPayload, "issuedAt"> & { issuedAt?: string },
  privateKey: string,
  publicKey: string
): SignedReceipt {
  const payload: SignedReceiptPayload = {
    version: input.version || "1",
    receiptId: input.receiptId,
    actionRequestId: input.actionRequestId,
    orgId: input.orgId,
    agentId: input.agentId,
    tool: input.tool,
    action: input.action,
    paramHash: input.paramHash,
    decision: input.decision,
    shadowMode: input.shadowMode,
    shadowDecision: input.shadowDecision,
    ruleId: input.ruleId,
    reason: input.reason,
    timestamp: input.timestamp,
    issuedAt: input.issuedAt || new Date().toISOString(),
  };

  const canonicalString = canonicalJson(payload);
  const signatureBuffer = sign(
    null,
    Buffer.from(canonicalString, "utf8"),
    privateKey
  );

  return {
    ...payload,
    publicKey,
    signature: signatureBuffer.toString("hex"),
  };
}

export interface ReceiptVerificationResult {
  valid: boolean;
  error?: string;
}

/**
 * Verifies the integrity and authenticity of a signed receipt completely offline
 * without network or database dependencies.
 */
export function verifySignedReceipt(
  receipt: SignedReceipt,
  expectedPublicKey?: string
): ReceiptVerificationResult {
  if (!receipt || !receipt.signature || !receipt.publicKey) {
    return { valid: false, error: "Missing receipt signature or public key" };
  }

  if (expectedPublicKey && receipt.publicKey.trim() !== expectedPublicKey.trim()) {
    return {
      valid: false,
      error: `Public key mismatch: receipt signed by unrecognized key`,
    };
  }

  const payload: SignedReceiptPayload = {
    version: receipt.version,
    receiptId: receipt.receiptId,
    actionRequestId: receipt.actionRequestId,
    orgId: receipt.orgId,
    agentId: receipt.agentId,
    tool: receipt.tool,
    action: receipt.action,
    paramHash: receipt.paramHash,
    decision: receipt.decision,
    shadowMode: receipt.shadowMode,
    shadowDecision: receipt.shadowDecision,
    ruleId: receipt.ruleId,
    reason: receipt.reason,
    timestamp: receipt.timestamp,
    issuedAt: receipt.issuedAt,
  };

  const canonicalString = canonicalJson(payload);

  try {
    const isValid = verify(
      null,
      Buffer.from(canonicalString, "utf8"),
      receipt.publicKey,
      Buffer.from(receipt.signature, "hex")
    );

    if (!isValid) {
      return {
        valid: false,
        error: "Signature verification failed: payload has been modified or signature is invalid",
      };
    }

    return { valid: true };
  } catch (err: any) {
    return {
      valid: false,
      error: `Cryptographic error during receipt verification: ${err.message}`,
    };
  }
}

/**
 * Exports a signed receipt to formatted JSON string.
 */
export function exportReceiptToJson(receipt: SignedReceipt): string {
  return JSON.stringify(receipt, null, 2);
}

/**
 * Parses and validates the shape of a JSON string into a SignedReceipt.
 */
export function parseReceiptFromJson(json: string): SignedReceipt {
  const parsed = JSON.parse(json);
  if (!parsed.signature || !parsed.publicKey || !parsed.receiptId) {
    throw new Error("Invalid receipt format: missing required cryptographic fields");
  }
  return parsed as SignedReceipt;
}
