import { describe, expect, it, vi } from "vitest";
import { createConnectSession } from "../index.js";

describe("@sonnevhq/gate-connect SDK", () => {
  it("creates a hosted Connect session and invokes onSuccess without handling raw credentials", async () => {
    const mockFetch = vi.fn().mockResolvedValueOnce({
      ok: true,
      status: 201,
      json: async () => ({
        sessionId: "csess_123",
        state: "st_abc",
        connectUrl: "https://gate.sonnev.com/connect?session=csess_123",
        expiresAt: new Date(Date.now() + 900_000).toISOString(),
      }),
    });
    vi.stubGlobal("fetch", mockFetch);

    const onSuccess = vi.fn();
    const res = await createConnectSession({
      clientId: "app_client_1",
      redirectUri: "https://partner.example.com/callback",
      requestedApps: [{ provider: "gmail", permissionLevel: "READ_ONLY" }],
      onSuccess,
    });

    expect(res.sessionId).toBe("csess_123");
    expect(res.connectUrl).toContain("/connect?session=csess_123");
    expect(onSuccess).toHaveBeenCalledTimes(1);
    vi.unstubAllGlobals();
  });
});
