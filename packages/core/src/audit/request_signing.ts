import { createHash, generateKeyPairSync, sign, verify } from "crypto";

export interface AgentSigningKeyPair {
  publicKey: string;
  privateKey: string;
}

export interface AgentRequestSignature {
  signature: string;
  timestamp: string;
  nonce: string;
  bodyHash: string;
}

/**
 * Generates an Ed25519 keypair for agent request signing.
 */
export function generateAgentSigningKeyPair(): AgentSigningKeyPair {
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
 * Computes the SHA-256 hex digest of the raw request body.
 * An empty string or undefined body produces the SHA-256 hash of "".
 */
export function computeRequestBodyHash(body?: string | Buffer | null): string {
  const content = body ?? "";
  return createHash("sha256").update(content).digest("hex");
}

/**
 * Canonical signing payload structure for agent request authentication.
 * Format: `${timestamp}\n${nonce}\n${bodyHash}`
 */
export function buildAgentSigningPayload(
  timestamp: string | number,
  nonce: string,
  bodyHash: string
): string {
  return `${timestamp}\n${nonce}\n${bodyHash}`;
}

/**
 * Signs an HTTP request using an agent's Ed25519 private key.
 */
export function signAgentRequest(params: {
  privateKey: string;
  body?: string | Buffer | null;
  timestamp?: string | number;
  nonce?: string;
}): AgentRequestSignature {
  const timestamp = (params.timestamp ?? new Date().toISOString()).toString();
  const nonce =
    params.nonce ??
    `${Date.now()}_${Math.random().toString(36).substring(2, 10)}${Math.random().toString(36).substring(2, 10)}`;
  const bodyHash = computeRequestBodyHash(params.body);
  const payload = buildAgentSigningPayload(timestamp, nonce, bodyHash);

  const sigBuffer = sign(null, Buffer.from(payload, "utf8"), params.privateKey);

  return {
    signature: sigBuffer.toString("hex"),
    timestamp,
    nonce,
    bodyHash,
  };
}

/**
 * Verifies an Ed25519 agent request signature against the registered public key.
 */
export function verifyAgentRequestSignature(params: {
  publicKey: string;
  timestamp: string | number;
  nonce: string;
  bodyHash: string;
  signature: string;
}): { valid: boolean; error?: string } {
  try {
    const { publicKey, timestamp, nonce, bodyHash, signature } = params;
    if (!publicKey || !timestamp || !nonce || !bodyHash || !signature) {
      return { valid: false, error: "Missing required signature parameters" };
    }

    const payload = buildAgentSigningPayload(timestamp, nonce, bodyHash);
    const dataBuffer = Buffer.from(payload, "utf8");

    // Detect hex vs base64 encoding
    const isHex = /^[0-9a-fA-F]+$/.test(signature) && signature.length === 128;
    const sigBuffer = isHex
      ? Buffer.from(signature, "hex")
      : Buffer.from(signature, "base64");

    // If publicKey is raw 32-byte (base64 or hex), wrap with SPKI header
    let formattedKey: string | Buffer = publicKey.trim();
    if (!formattedKey.includes("-----BEGIN PUBLIC KEY-----")) {
      const rawBytes = /^[0-9a-fA-F]{64}$/.test(formattedKey)
        ? Buffer.from(formattedKey, "hex")
        : Buffer.from(formattedKey, "base64");

      if (rawBytes.length === 32) {
        // Standard Ed25519 SPKI DER prefix: 302a300506032b6570032100
        formattedKey = Buffer.concat([
          Buffer.from("302a300506032b6570032100", "hex"),
          rawBytes,
        ]);
      }
    }

    const isValid = verify(null, dataBuffer, formattedKey, sigBuffer);
    if (!isValid) {
      return { valid: false, error: "Invalid Ed25519 signature" };
    }

    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: `Signature verification failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
