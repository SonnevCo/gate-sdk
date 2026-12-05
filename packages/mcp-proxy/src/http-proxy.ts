import http from "http";
import { URL } from "url";

export interface HttpProxyOptions {
  port: number;
  upstreamUrl: string;
  gateUrl?: string;
  apiKey?: string;
  agentId?: string;
  host?: string;
  mode?: "fail-closed" | "fail-open";
  pollIntervalMs?: number;
  approvalTimeoutMs?: number;
}

export function startHttpProxy(options: HttpProxyOptions): http.Server {
  const {
    port,
    upstreamUrl,
    gateUrl = process.env.SONNEV_GATE_URL || "http://localhost:3000",
    apiKey = process.env.SONNEV_GATE_API_KEY || "sg_proxy_key",
    agentId = process.env.SONNEV_GATE_AGENT_ID || "http-proxy-agent",
    host = "0.0.0.0",
    mode = "fail-closed",
    pollIntervalMs = 100,
    approvalTimeoutMs = 5000,
  } = options;

  const upstream = new URL(upstreamUrl);

  const server = http.createServer((req, res) => {
    const startTime = Date.now();
    const targetUrl = new URL(req.url || "/", upstream);

    // Buffer incoming request body
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(chunk));

    req.on("end", async () => {
      const bodyBuffer = Buffer.concat(chunks);
      let parsedBody: Record<string, unknown> = {};

      if (bodyBuffer.length > 0) {
        try {
          parsedBody = JSON.parse(bodyBuffer.toString("utf-8"));
        } catch {
          parsedBody = { raw: bodyBuffer.toString("utf-8") };
        }
      }

      // Helper to forward the request to upstream
      const forwardToUpstream = (extraHeaders: Record<string, string> = {}) => {
        const proxyHeaders: http.OutgoingHttpHeaders = { ...req.headers };
        proxyHeaders.host = upstream.host;
        proxyHeaders["x-forwarded-for"] =
          (req.headers["x-forwarded-for"] ? `${req.headers["x-forwarded-for"]}, ` : "") +
          (req.socket.remoteAddress || "127.0.0.1");
        proxyHeaders["x-forwarded-proto"] = "http";

        delete proxyHeaders["x-gate-tool"];
        delete proxyHeaders["x-gate-agent-id"];

        const proxyReq = http.request(
          targetUrl,
          {
            method: req.method,
            headers: proxyHeaders,
          },
          (proxyRes) => {
            res.writeHead(proxyRes.statusCode || 502, {
              ...proxyRes.headers,
              "x-sonnev-proxy": "inline-gate-v1",
              ...extraHeaders,
            });
            proxyRes.pipe(res);

            proxyRes.on("end", () => {
              const duration = Date.now() - startTime;
              console.log(
                `[SONNEV Proxy] ${req.method} ${req.url} -> ${proxyRes.statusCode} (${duration}ms)`
              );
            });
          }
        );

        proxyReq.on("error", (err) => {
          console.error(`[SONNEV Proxy] Upstream connection error (${upstreamUrl}):`, err.message);
          if (!res.headersSent) {
            res.writeHead(502, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                error: "Bad Gateway",
                message: `SONNEV Gate proxy could not connect to upstream at ${upstreamUrl}: ${err.message}`,
              })
            );
          }
        });

        if (bodyBuffer.length > 0) {
          proxyReq.write(bodyBuffer);
        }
        proxyReq.end();
      };

      // Extract tool, action, and parameters for Gate policy check
      const toolHeader = req.headers["x-gate-tool"];
      const agentIdHeader = req.headers["x-gate-agent-id"];
      const tool = typeof toolHeader === "string" ? toolHeader : `${req.method} ${targetUrl.pathname}`;
      const effectiveAgentId = typeof agentIdHeader === "string" ? agentIdHeader : agentId;

      const queryParams: Record<string, unknown> = {};
      targetUrl.searchParams.forEach((v, k) => {
        queryParams[k] = v;
      });

      const params = {
        ...queryParams,
        ...parsedBody,
      };

      // 1. Check with Gate policy enforcement barrier
      try {
        const checkRes = await fetch(`${gateUrl}/api/v1/actions/check`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            agentId: effectiveAgentId,
            tool,
            action: req.method,
            params,
          }),
        });

        if (!checkRes.ok) {
          if (mode === "fail-open") {
            console.warn(`[SONNEV Proxy] Gate returned ${checkRes.status}. Failing open.`);
            forwardToUpstream({ "x-sonnev-gate-mode": "fail-open" });
            return;
          }

          res.writeHead(502, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Bad Gateway",
              message: `SONNEV Gate policy check failed with HTTP ${checkRes.status}. Intercepting in fail-closed mode.`,
            })
          );
          return;
        }

        const checkData = (await checkRes.json()) as {
          decision: "allow" | "deny" | "require_approval";
          reason?: string;
          actionId?: string;
          approvalId?: string;
          matchedRule?: { id: string; name: string };
          receipt?: { signature?: string };
        };

        const decision = checkData.decision;

        // 2. DENY: Immediately block, upstream NEVER called
        if (decision === "deny") {
          res.writeHead(403, {
            "Content-Type": "application/json",
            "x-sonnev-proxy": "inline-gate-v1",
            "x-sonnev-gate-decision": "deny",
          });
          res.end(
            JSON.stringify({
              error: "Forbidden",
              decision: "deny",
              reason: checkData.reason || "Blocked by SONNEV Gate policy enforcement.",
              ruleId: checkData.matchedRule?.id,
            })
          );
          return;
        }

        // 3. REQUIRE_APPROVAL: Hold connection, poll Gate for operator decision
        if (decision === "require_approval") {
          const actionId = checkData.actionId || checkData.approvalId;
          if (!actionId) {
            res.writeHead(403, {
              "Content-Type": "application/json",
              "x-sonnev-proxy": "inline-gate-v1",
              "x-sonnev-gate-decision": "require_approval",
            });
            res.end(
              JSON.stringify({
                error: "Forbidden",
                decision: "require_approval",
                reason: checkData.reason || "Action requires operator approval.",
              })
            );
            return;
          }

          const pollStart = Date.now();
          let pollStatus: "approved" | "rejected" | "pending" = "pending";

          while (Date.now() - pollStart < approvalTimeoutMs) {
            await new Promise((r) => setTimeout(r, pollIntervalMs));
            try {
              const actionRes = await fetch(`${gateUrl}/api/v1/actions/${actionId}`, {
                headers: { Authorization: `Bearer ${apiKey}` },
              });
              if (actionRes.ok) {
                const actionData = (await actionRes.json()) as { status?: string; decision?: string };
                if (actionData.status === "approved" || actionData.decision === "allow") {
                  pollStatus = "approved";
                  break;
                }
                if (actionData.status === "rejected" || actionData.status === "denied" || actionData.decision === "deny") {
                  pollStatus = "rejected";
                  break;
                }
              }
            } catch {
              // Network retry during poll
            }
          }

          if (pollStatus === "approved") {
            forwardToUpstream({ "x-sonnev-gate-decision": "approved" });
            return;
          }

          if (pollStatus === "rejected") {
            res.writeHead(403, {
              "Content-Type": "application/json",
              "x-sonnev-proxy": "inline-gate-v1",
              "x-sonnev-gate-decision": "rejected",
            });
            res.end(
              JSON.stringify({
                error: "Forbidden",
                decision: "deny",
                reason: "Action approval was rejected by operator.",
              })
            );
            return;
          }

          // Timeout reached
          res.writeHead(408, {
            "Content-Type": "application/json",
            "x-sonnev-proxy": "inline-gate-v1",
            "x-sonnev-gate-decision": "timeout",
          });
          res.end(
            JSON.stringify({
              error: "Request Timeout",
              decision: "require_approval",
              reason: `Action approval timed out after ${approvalTimeoutMs}ms without operator decision.`,
            })
          );
          return;
        }

        // 4. ALLOW: Forward to upstream
        forwardToUpstream({
          "x-sonnev-gate-decision": "allow",
          ...(checkData.receipt?.signature ? { "x-sonnev-receipt": checkData.receipt.signature } : {}),
        });
      } catch (err: any) {
        if (mode === "fail-open") {
          console.warn(`[SONNEV Proxy] Gate unreachable (${gateUrl}): ${err.message}. Failing open.`);
          forwardToUpstream({ "x-sonnev-gate-mode": "fail-open" });
          return;
        }

        res.writeHead(503, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "Service Unavailable",
            message: `SONNEV Gate is unreachable at ${gateUrl}. Failing closed: request blocked.`,
          })
        );
      }
    });
  });

  server.listen(port, host, () => {
    console.log(
      `[SONNEV Gate Proxy] Listening on http://${host}:${port} -> proxying upstream ${upstreamUrl} (Gate: ${gateUrl}, Mode: ${mode})`
    );
  });

  return server;
}
