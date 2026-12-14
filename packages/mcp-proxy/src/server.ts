import type { Readable, Writable } from "stream";
import {
  evaluatePolicy,
  GENESIS_HASH,
  parsePolicy,
  parseReceiptFromJson,
  redactDefaultSensitiveValues,
  redactSensitiveParams,
  verifyAuditChain,
  verifySignedReceipt,
  type AuditEventRecord,
  type Policy,
  type SignedReceipt,
} from "@sonnevhq/core";
import { SonnevGate } from "@sonnevhq/gate";
import type { JsonRpcRequest, JsonRpcResponse } from "./proxy.js";

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  annotations: McpToolAnnotations;
  inputSchema: {
    type: "object";
    properties: Record<string, unknown>;
    required?: string[];
  };
}

export const GATE_MCP_VERSION = "0.2.4";

export const GATE_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: "evaluate_policy",
    description:
      "Deterministically evaluate an AI agent action request against a SONNEV Gate YAML or JSON policy completely offline (default-deny, first-match-wins priority order, typed parameter validation, and optional shadow mode). Returns decision ('allow', 'deny', or 'require_approval'), matchedRule, reason, evaluatedRulesCount, redactedParams, and timestamp. Use for local policy testing and dry runs; use check_remote_action to enforce live organization policies through the Gate Control Plane.",
    annotations: {
      title: "Evaluate Deterministic Policy",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        policy: {
          type: "string",
          description:
            "SONNEV Gate policy document encoded as YAML or JSON string (must include id, name, tool, optional version string e.g. '1.0.0', and rules array).",
        },
        tool: {
          type: "string",
          description:
            "Name of the tool the agent wants to invoke (e.g. 'send_payment', 'delete_file', 'github.issues.create').",
        },
        agentId: {
          type: "string",
          description:
            "Identifier of the requesting agent (default: 'agent_local'). Matched against policy.agentId if scoped.",
        },
        action: {
          type: "string",
          description:
            "Optional sub-action name within the tool (e.g. 'transfer', 'read', 'delete').",
        },
        params: {
          type: "object",
          description:
            "Key-value map of parameters supplied to the tool call that policy rules will evaluate.",
        },
        agentMode: {
          type: "string",
          enum: ["enforce", "shadow"],
          description:
            "Evaluation mode: 'enforce' blocks denied actions (default); 'shadow' logs what would have been denied while allowing execution.",
        },
      },
      required: ["policy", "tool", "params"],
    },
  },
  {
    name: "redact_parameters",
    description:
      "Redact sensitive fields from an AI agent tool call payload locally before logging, auditing, or forwarding downstream. Supports dot-notation paths with wildcards (e.g. 'payment.card_number', 'users.*.ssn') plus built-in sensitive key regex scrubbing (passwords, API keys, JWTs, bearer tokens, CVVs). Purely local and side-effect free; returns redactedParams, appliedPaths, and defaultScrubbingApplied.",
    annotations: {
      title: "Redact Sensitive Parameters",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        params: {
          type: "object",
          description:
            "Arbitrary JSON object representing tool input or output parameters to scrub.",
        },
        sensitivePaths: {
          type: "array",
          items: { type: "string" },
          description:
            "Optional list of dot-notation field paths or wildcards to replace with '[REDACTED]' (e.g. ['password', 'payment.card_number', 'users.*.ssn']).",
        },
        applyDefaultPatterns: {
          type: "boolean",
          description:
            "When true (default), also recursively redacts keys matching standard secret patterns (password, secret, token, api_key, auth, card, ssn).",
        },
      },
      required: ["params"],
    },
  },
  {
    name: "verify_receipt",
    description:
      "Cryptographically verify an Ed25519 signed SONNEV Gate execution receipt completely offline with zero network or database calls. Detects payload tampering, forged signatures, and public key mismatches. Returns { valid, error?, receiptId?, decision?, tool?, issuedAt? }. Use for single signed receipts; use verify_audit_chain to verify a sequence of hash-chained audit events.",
    annotations: {
      title: "Verify Ed25519 Execution Receipt",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        receiptJson: {
          type: "string",
          description:
            "JSON-serialized SignedReceipt object containing version, receiptId, actionRequestId, paramHash, decision, timestamp, issuedAt, publicKey (PEM SPKI), and hex signature.",
        },
        expectedPublicKey: {
          type: "string",
          description:
            "Optional PEM-encoded Ed25519 SPKI public key to pin against receipt.publicKey so untrusted signing keys are rejected.",
        },
      },
      required: ["receiptJson"],
    },
  },
  {
    name: "verify_audit_chain",
    description:
      "Verify the SHA-256 hash-chain integrity of an ordered array of SONNEV Gate audit events completely offline. Detects modified event payloads, altered timestamps, or broken prevEventHash links. Returns { isValid, totalEvents, brokenIndex?, error? }. Use for audit log exports; use verify_receipt for individual Ed25519 execution receipts.",
    annotations: {
      title: "Verify SHA-256 Audit Chain",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        events: {
          type: "array",
          items: { type: "object" },
          description:
            "Ordered array of AuditEventRecord objects, each containing prevEventHash, hash, eventId, orgId, agentId, tool, timestamp, decision, reason, and params.",
        },
        expectedGenesisHash: {
          type: "string",
          description: `Optional expected genesis prevEventHash for index 0 (defaults to '${GENESIS_HASH}').`,
        },
      },
      required: ["events"],
    },
  },
  {
    name: "check_remote_action",
    description:
      "Submit a live agent action request to the SONNEV Gate Control Plane (SONNEV_GATE_URL, default https://gate.sonnev.com) using SONNEV_GATE_API_KEY for centralized policy evaluation, human-in-the-loop approval routing, and signed Ed25519 receipt issuance. Fails closed with an error if SONNEV_GATE_API_KEY is unset or the gateway is unreachable. Use evaluate_policy instead for offline local policy checks.",
    annotations: {
      title: "Check Action via Gate Control Plane",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        tool: {
          type: "string",
          description:
            "Name of the external tool or action to authorize (e.g. 'send_payment', 'github.issues.create').",
        },
        action: {
          type: "string",
          description: "Optional action verb or sub-operation name.",
        },
        params: {
          type: "object",
          description:
            "Action parameters submitted for remote deterministic policy evaluation.",
        },
        waitForApproval: {
          type: "boolean",
          description:
            "When true, waits for human operator approval if the remote decision is 'pending_approval' (default: false, returns immediately).",
        },
      },
      required: ["tool", "params"],
    },
  },
];

export const GATE_MCP_PROMPTS = [
  {
    name: "plan_governed_action",
    description:
      "Inspect policy rules, redact sensitive parameters, and verify deterministic allow/deny/approval behavior before proposing an external agent action.",
    arguments: [
      {
        name: "goal",
        description: "The real-world action the agent wants to accomplish",
        required: true,
      },
      {
        name: "provider",
        description: "Target application provider (e.g. gmail, github, stripe)",
        required: false,
      },
    ],
  },
  {
    name: "audit_agent_access",
    description:
      "Verify Ed25519 execution receipts and SHA-256 audit chains and summarize least-privilege policy coverage for an autonomous agent.",
    arguments: [
      {
        name: "agentId",
        description: "Optional agent identifier to audit",
        required: false,
      },
    ],
  },
];

export const GATE_MCP_RESOURCES = [
  {
    uri: "gate://policy-schema",
    name: "SONNEV Gate Policy Schema & Example",
    description:
      "Reference JSON/YAML schema, condition operators, and starter deterministic policy example for evaluate_policy.",
    mimeType: "application/json",
  },
  {
    uri: "gate://providers",
    name: "Supported Providers & Proxy CLI Modes",
    description:
      "Built-in providers governed by SONNEV Gate Control Plane plus stdio MCP proxy and inline HTTP reverse-proxy usage.",
    mimeType: "application/json",
  },
];

export interface GateMcpStdioServerOptions {
  input: Readable;
  output: Writable;
  gateUrl?: string;
  apiKey?: string;
}

export class GateMcpStdioServer {
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly gateUrl: string;
  private readonly apiKey?: string;

  constructor(options: GateMcpStdioServerOptions) {
    this.input = options.input;
    this.output = options.output;
    this.gateUrl =
      options.gateUrl ||
      process.env.SONNEV_GATE_URL ||
      "https://gate.sonnev.com";
    this.apiKey = options.apiKey || process.env.SONNEV_GATE_API_KEY;
    this.setupReader();
  }

  private setupReader() {
    let buffer = "";
    this.input.on("data", (chunk: Buffer | string) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed) {
          this.handleLine(trimmed).catch((err) => {
            console.error("[SONNEV Gate MCP] Error handling message:", err);
          });
        }
      }
    });

    this.input.on("end", () => {
      const trimmed = buffer.trim();
      if (trimmed) {
        this.handleLine(trimmed).catch((err) => {
          console.error("[SONNEV Gate MCP] Error handling trailing message:", err);
        });
      }
    });
  }

  private async handleLine(line: string) {
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(line) as JsonRpcRequest;
    } catch (err: any) {
      this.write({
        jsonrpc: "2.0",
        id: undefined,
        error: { code: -32700, message: `Parse error: ${err?.message || "Invalid JSON"}` },
      });
      return;
    }

    // Notifications without an id do not expect a response
    if (req.id === undefined && req.method?.startsWith("notifications/")) {
      return;
    }

    const res = await this.handleRequest(req);
    if (res) {
      this.write(res);
    }
  }

  public async handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    const id = req.id;
    const method = req.method;
    const params = (req.params || {}) as Record<string, unknown>;

    if (method === "notifications/initialized") {
      return id !== undefined ? { jsonrpc: "2.0", id, result: {} } : null;
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "initialize") {
      const requestedVersion =
        typeof params.protocolVersion === "string"
          ? params.protocolVersion
          : "2024-11-05";
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: requestedVersion,
          serverInfo: {
            name: "sonnev-gate-mcp",
            version: GATE_MCP_VERSION,
          },
          capabilities: {
            tools: { listChanged: false },
            prompts: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
          },
          instructions:
            "SONNEV Gate deterministic execution barrier MCP server. Use evaluate_policy, redact_parameters, verify_receipt, and verify_audit_chain completely offline with zero credentials, or set SONNEV_GATE_API_KEY to enforce live Control Plane approvals via check_remote_action. To wrap any upstream stdio MCP server transparently, launch with '--upstream \"<command>\"'.",
        },
      };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: GATE_MCP_TOOLS },
      };
    }

    if (method === "prompts/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { prompts: GATE_MCP_PROMPTS },
      };
    }

    if (method === "prompts/get") {
      const promptName = String(params.name || "");
      const args = (params.arguments as Record<string, string> | undefined) || {};
      if (promptName === "plan_governed_action") {
        const goal = args.goal || "the requested external action";
        const providerNote = args.provider ? ` on ${args.provider}` : "";
        return {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Plan and validate a policy-compliant external agent action.",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Before executing "${goal}"${providerNote}, run redact_parameters to ensure no secrets leak, test the candidate action with evaluate_policy (default-deny), and only invoke check_remote_action once policy constraints and approval rules are verified.`,
                },
              },
            ],
          },
        };
      }
      if (promptName === "audit_agent_access") {
        const target = args.agentId ? ` for agent '${args.agentId}'` : "";
        return {
          jsonrpc: "2.0",
          id,
          result: {
            description: "Cryptographically audit agent execution receipts and hash chain.",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Audit execution integrity${target}: verify each Ed25519 receipt with verify_receipt, validate the ordered SHA-256 log with verify_audit_chain, and flag any policy denials or tampering.`,
                },
              },
            ],
          },
        };
      }
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown prompt: ${promptName}` },
      };
    }

    if (method === "resources/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { resources: GATE_MCP_RESOURCES },
      };
    }

    if (method === "resources/read") {
      const uri = String(params.uri || "");
      if (uri === "gate://policy-schema") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: "application/json",
                text: JSON.stringify(
                  {
                    operators: [
                      "==",
                      "!=",
                      "<",
                      "<=",
                      ">",
                      ">=",
                      "in",
                      "not_in",
                      "contains",
                      "starts_with",
                      "ends_with",
                      "regex",
                      "exists",
                      "not_exists",
                    ],
                    effects: ["allow", "deny", "require_approval"],
                    examplePolicy: {
                      id: "pol_payments_v1",
                      name: "Payment Spending Guardrail",
                      version: "1.0.0",
                      tool: "send_payment",
                      sensitiveParams: ["card_number", "api_key"],
                      rules: [
                        {
                          id: "rule_small_allow",
                          name: "Auto-allow payments under 100",
                          priority: 10,
                          effect: "allow",
                          reason: "Within autonomous spend threshold",
                          conditions: [{ field: "amount", operator: "<=", value: 100 }],
                        },
                        {
                          id: "rule_mid_approve",
                          name: "Require human approval for 100-5000",
                          priority: 20,
                          effect: "require_approval",
                          reason: "Exceeds autonomous spend limit",
                          conditions: [{ field: "amount", operator: "<=", value: 5000 }],
                        },
                      ],
                    },
                  },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }
      if (uri === "gate://providers") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: "application/json",
                text: JSON.stringify(
                  {
                    organization: "SONNEV",
                    homepage: "https://gate.sonnev.com",
                    hostedMcpEndpoint: "https://gate.sonnev.com/api/v1/mcp",
                    license: "Apache-2.0 (SDK & MCP Proxy)",
                    governedProviders: [
                      "gmail",
                      "google_calendar",
                      "google_drive",
                      "slack",
                      "github",
                      "linear",
                      "notion",
                      "stripe",
                      "hubspot",
                      "custom:<slug>",
                    ],
                    cliModes: {
                      standaloneMcpServer: "npx -y @sonnevhq/mcp-proxy",
                      stdioGovernanceProxy:
                        "npx -y @sonnevhq/mcp-proxy --fail-closed --upstream \"<mcp-command>\"",
                      httpGovernanceProxy:
                        "npx -y @sonnevhq/mcp-proxy proxy --port 8080 --upstream http://localhost:3000",
                    },
                  },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown resource URI: ${uri}` },
      };
    }

    if (method === "tools/call") {
      const toolName = String(params.name || "");
      const toolArgs = (params.arguments as Record<string, unknown> | undefined) || {};
      return this.executeTool(id, toolName, toolArgs);
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  }

  private async executeTool(
    id: string | number | undefined,
    toolName: string,
    args: Record<string, unknown>
  ): Promise<JsonRpcResponse> {
    try {
      if (toolName === "evaluate_policy") {
        const rawPolicy = args.policy;
        let policy: Policy;
        if (typeof rawPolicy === "string") {
          policy = parsePolicy(rawPolicy);
        } else if (rawPolicy && typeof rawPolicy === "object") {
          policy = parsePolicy(JSON.stringify(rawPolicy));
        } else {
          return this.toolError(id, "Missing required 'policy' YAML or JSON string.");
        }

        const tool = String(args.tool || "").trim();
        if (!tool) {
          return this.toolError(id, "Missing required 'tool' name.");
        }

        const agentId =
          typeof args.agentId === "string" && args.agentId.trim()
            ? args.agentId.trim()
            : "agent_local";
        const action = typeof args.action === "string" ? args.action : undefined;
        const actionParams =
          args.params && typeof args.params === "object" && !Array.isArray(args.params)
            ? (args.params as Record<string, unknown>)
            : {};
        const agentMode = args.agentMode === "shadow" ? "shadow" : "enforce";

        const result = evaluatePolicy(
          policy,
          { agentId, tool, action, params: actionParams },
          { agentMode }
        );
        return this.toolSuccess(id, result);
      }

      if (toolName === "redact_parameters") {
        if (!args.params || typeof args.params !== "object" || Array.isArray(args.params)) {
          return this.toolError(id, "Parameter 'params' must be a JSON object.");
        }
        const sensitivePaths = Array.isArray(args.sensitivePaths)
          ? args.sensitivePaths.filter((p): p is string => typeof p === "string")
          : [];
        const applyDefaultPatterns = args.applyDefaultPatterns !== false;

        let redacted: unknown = redactSensitiveParams(
          args.params as Record<string, unknown>,
          sensitivePaths
        );
        if (applyDefaultPatterns) {
          redacted = redactDefaultSensitiveValues(redacted);
        }

        return this.toolSuccess(id, {
          redactedParams: redacted,
          appliedPaths: sensitivePaths,
          defaultScrubbingApplied: applyDefaultPatterns,
        });
      }

      if (toolName === "verify_receipt") {
        let receipt: SignedReceipt;
        if (typeof args.receiptJson === "string") {
          receipt = parseReceiptFromJson(args.receiptJson);
        } else if (args.receiptJson && typeof args.receiptJson === "object") {
          receipt = parseReceiptFromJson(JSON.stringify(args.receiptJson));
        } else {
          return this.toolError(id, "Missing required 'receiptJson' string.");
        }

        const expectedPublicKey =
          typeof args.expectedPublicKey === "string" && args.expectedPublicKey.trim()
            ? args.expectedPublicKey
            : undefined;
        const verification = verifySignedReceipt(receipt, expectedPublicKey);

        return this.toolSuccess(id, {
          ...verification,
          receiptId: receipt.receiptId,
          decision: receipt.decision,
          tool: receipt.tool,
          issuedAt: receipt.issuedAt,
        });
      }

      if (toolName === "verify_audit_chain") {
        if (!Array.isArray(args.events)) {
          return this.toolError(id, "Parameter 'events' must be an array of audit events.");
        }
        const expectedGenesisHash =
          typeof args.expectedGenesisHash === "string" && args.expectedGenesisHash.trim()
            ? args.expectedGenesisHash.trim()
            : GENESIS_HASH;
        const result = verifyAuditChain(
          args.events as AuditEventRecord[],
          expectedGenesisHash
        );
        return this.toolSuccess(id, result);
      }

      if (toolName === "check_remote_action") {
        if (!this.apiKey) {
          return this.toolError(
            id,
            "Fail-closed: SONNEV_GATE_API_KEY is not configured. Set SONNEV_GATE_API_KEY (and optional SONNEV_GATE_URL, default https://gate.sonnev.com) for live Control Plane enforcement, or use evaluate_policy for offline policy checks."
          );
        }
        const tool = String(args.tool || "").trim();
        if (!tool) {
          return this.toolError(id, "Missing required 'tool' name.");
        }
        const action = typeof args.action === "string" ? args.action : undefined;
        const actionParams =
          args.params && typeof args.params === "object" && !Array.isArray(args.params)
            ? (args.params as Record<string, unknown>)
            : {};

        const gate = new SonnevGate({
          apiKey: this.apiKey,
          endpoint: this.gateUrl,
        });

        const check = await gate.checkAction({
          tool,
          action,
          params: actionParams,
        });

        if (args.waitForApproval === true && check.decision === "pending_approval") {
          const finalStatus = await gate.waitForApproval(check.id);
          return this.toolSuccess(id, { check, approvalResult: finalStatus });
        }

        return this.toolSuccess(id, check);
      }

      return this.toolError(
        id,
        `Unknown tool '${toolName}'. Available tools: ${GATE_MCP_TOOLS.map((t) => t.name).join(", ")}.`
      );
    } catch (err: any) {
      return this.toolError(id, err?.message || String(err));
    }
  }

  private toolSuccess(id: string | number | undefined, payload: unknown): JsonRpcResponse {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
      },
    };
  }

  private toolError(id: string | number | undefined, message: string): JsonRpcResponse {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify({ error: message }) }],
      },
    };
  }

  private write(response: JsonRpcResponse) {
    this.output.write(JSON.stringify(response) + "\n");
  }
}
