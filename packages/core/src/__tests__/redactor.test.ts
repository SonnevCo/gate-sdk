import { describe, expect, it } from "vitest";
import { redactSensitiveParams } from "../engine/redactor.js";

describe("Parameter Redactor", () => {
  it("should return identical copy when sensitivePaths is empty", () => {
    const params = { amount: 100, recipient: "Alice" };
    const result = redactSensitiveParams(params, []);
    expect(result).toEqual(params);
    expect(result).not.toBe(params); // immutability check
  });

  it("should redact top-level fields", () => {
    const params = {
      amount: 100,
      card_number: "4111-2222-3333-4444",
      cvv: "123",
    };

    const result = redactSensitiveParams(params, ["card_number", "cvv"]);
    expect(result.amount).toBe(100);
    expect(result.card_number).toBe("[REDACTED]");
    expect(result.cvv).toBe("[REDACTED]");
    // Ensure original object was not mutated
    expect(params.card_number).toBe("4111-2222-3333-4444");
  });

  it("should redact nested dot-paths", () => {
    const params = {
      order: {
        id: "ord_99",
        payment: {
          token: "tok_secret_999",
          amount: 500,
        },
      },
    };

    const result = redactSensitiveParams(params, ["order.payment.token"]);
    expect(result.order.payment.token).toBe("[REDACTED]");
    expect(result.order.payment.amount).toBe(500);
    expect(result.order.id).toBe("ord_99");
  });

  it("should redact wildcard object fields", () => {
    const params = {
      credentials: {
        apiKey: "key_123",
        secret: "sec_456",
      },
      publicInfo: "visible",
    };

    const result = redactSensitiveParams(params, ["credentials.*"]);
    expect(result.credentials.apiKey).toBe("[REDACTED]");
    expect(result.credentials.secret).toBe("[REDACTED]");
    expect(result.publicInfo).toBe("visible");
  });

  it("should safely handle nonexistent paths and null values", () => {
    const params = {
      user: null,
      info: "test",
    };

    const result = redactSensitiveParams(params, ["user.password", "nonexistent.field"]);
    expect(result.info).toBe("test");
    expect(result.user).toBeNull();
  });

  it("MUST redact array elements when wildcard is at leaf position", () => {
    const params = {
      tokens: ["tok_abc", "tok_def", "tok_ghi"],
      nested: {
        keys: ["key_1", "key_2"],
      },
    };

    const result = redactSensitiveParams(params, ["tokens.*", "nested.keys.*"]);
    expect(result.tokens).toEqual(["[REDACTED]", "[REDACTED]", "[REDACTED]"]);
    expect((result.nested as any).keys).toEqual(["[REDACTED]", "[REDACTED]"]);
  });
});
