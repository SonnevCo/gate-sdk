import { describe, expect, it, vi } from "vitest";
import { SonnevGate, verifySignedReceipt } from "../index.js";
import { generateReceiptKeyPair, createSignedReceipt, computeParamHash } from "@sonnevhq/core";

describe("SDK Signed Receipts", () => {
  const TEST_KEY = "sg_test_sdk_key_12345678";
  const keyPair = generateReceiptKeyPair();

  it("should receive signed receipt from checkAction and verify it offline", async () => {
    const receipt = createSignedReceipt(
      {
        version: "1",
        receiptId: "rcpt_sdk_1",
        actionRequestId: "act_sdk_1",
        orgId: "org_1",
        agentId: "agt_1",
        tool: "send_payment",
        paramHash: computeParamHash({ amount: 100 }),
        decision: "allow",
        reason: "Authorized payment",
        timestamp: "2026-10-22T14:00:00Z",
      },
      keyPair.privateKey,
      keyPair.publicKey
    );

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      return new Response(
        JSON.stringify({
          id: "act_sdk_1",
          decision: "allow",
          reason: "Authorized payment",
          receipt,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const gate = new SonnevGate({
      apiKey: TEST_KEY,
      endpoint: "http://localhost:3000",
    });

    const res = await gate.checkAction({
      tool: "send_payment",
      params: { amount: 100 },
    });

    expect(res.receipt).toBeDefined();
    expect(res.receipt?.signature).toBe(receipt.signature);

    // Verify offline using gate instance method
    const instanceVerification = gate.verifyReceipt(res.receipt!);
    expect(instanceVerification.valid).toBe(true);

    // Verify offline using standalone SDK export
    const standaloneVerification = verifySignedReceipt(res.receipt!);
    expect(standaloneVerification.valid).toBe(true);

    fetchSpy.mockRestore();
  });
});
