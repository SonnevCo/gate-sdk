/**
 * Deep clones an object and redacts sensitive parameters based on specified dot-paths.
 * Example paths:
 * - "password"
 * - "payment.card_number"
 * - "users.*.ssn"
 * - "*.token"
 */
export function redactSensitiveParams(
  params: Record<string, unknown>,
  sensitivePaths: string[] = []
): Record<string, unknown> {
  if (!params || typeof params !== "object") {
    return {};
  }

  if (!sensitivePaths || sensitivePaths.length === 0) {
    return deepClone(params);
  }

  const cloned = deepClone(params);

  for (const path of sensitivePaths) {
    if (!path || typeof path !== "string") continue;
    redactPath(cloned, path.trim().split("."));
  }

  return cloned;
}

function redactPath(current: any, segments: string[]): void {
  if (!current || typeof current !== "object") return;
  if (segments.length === 0) return;

  const [head, ...tail] = segments;
  if (!head) return;

  if (head === "*") {
    // Wildcard matches all keys of the current object or array
    if (Array.isArray(current)) {
      for (let i = 0; i < current.length; i++) {
        if (tail.length === 0) {
          current[i] = "[REDACTED]";
        } else {
          redactPath(current[i], tail);
        }
      }
    } else {
      for (const key of Object.keys(current)) {
        if (tail.length === 0) {
          current[key] = "[REDACTED]";
        } else {
          redactPath(current[key], tail);
        }
      }
    }
    return;
  }

  if (tail.length === 0) {
    // Leaf node to redact
    if (Array.isArray(current)) {
      const idx = parseInt(head, 10);
      if (!isNaN(idx) && idx >= 0 && idx < current.length) {
        current[idx] = "[REDACTED]";
      }
    } else if (Object.prototype.hasOwnProperty.call(current, head)) {
      current[head] = "[REDACTED]";
    }
  } else {
    // Continue traversing
    if (Array.isArray(current)) {
      const idx = parseInt(head, 10);
      if (!isNaN(idx) && current[idx]) {
        redactPath(current[idx], tail);
      }
    } else if (current[head]) {
      redactPath(current[head], tail);
    }
  }
}

function deepClone<T>(obj: T): T {
  if (obj === null || typeof obj !== "object") {
    return obj;
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => deepClone(item)) as unknown as T;
  }
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    result[key] = deepClone((obj as Record<string, unknown>)[key]);
  }
  return result as T;
}

export const DEFAULT_SENSITIVE_KEY_REGEX =
  /(password|secret|token|card|cvv|ssn|private_?key|api_?key|access_?token|auth|bearer|credential|key_?hash)/i;

/**
 * Recursively redacts values for keys matching common sensitive patterns.
 * Used for default-deny parameter redaction and tool execution outputs & errors.
 */
export function redactDefaultSensitiveValues(data: unknown): unknown {
  if (data === null || typeof data !== "object") {
    return data;
  }

  if (Array.isArray(data)) {
    return data.map((item) => redactDefaultSensitiveValues(item));
  }

  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(data as Record<string, unknown>)) {
    if (DEFAULT_SENSITIVE_KEY_REGEX.test(key)) {
      result[key] = "[REDACTED]";
    } else if (typeof value === "object" && value !== null) {
      result[key] = redactDefaultSensitiveValues(value);
    } else {
      result[key] = value;
    }
  }
  return result;
}

export const MAX_REQUEST_BODY_BYTES = 512 * 1024; // 512 KB
export const MAX_OUTPUT_SIZE_BYTES = 128 * 1024; // 128 KB

