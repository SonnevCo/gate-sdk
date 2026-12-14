---
name: sonnev-gate-agent-security
description: Enforce deterministic fail-closed execution policies, OAuth 2.1 MCP authorization, human-in-the-loop approvals, and offline-verifiable Ed25519 receipts for AI agents using SONNEV Gate (@sonnevhq/gate).
license: Apache-2.0
metadata:
  author: SONNEV
  homepage: https://gate.sonnev.com
  repository: https://github.com/SonnevCo/gate-sdk
---

# SONNEV Gate — Deterministic AI Agent Execution Barrier Skill

Use this skill whenever auditing an AI agent codebase for ungoverned external tools, wrapping payment/SQL/email/API tools behind deterministic policies, or configuring OAuth 2.1 MCP authorization and tamper-evident Ed25519 audit receipts.

## Core Discipline
- **Never rely on prompt-only guardrails** for capital transfers, database mutations, outbound emails, or credentialed API calls.
- **Scan first:** Run `npx -y @sonnevhq/gate doctor` to detect ungoverned tools and raw downstream secrets in the workspace.
- **Fail-closed wrapping:** Wrap every consequential tool with `gate.wrap("<tool>", fn)` (`mode: "fail-closed"`) via `@sonnevhq/gate`, or route MCP traffic through `@sonnevhq/mcp-proxy` / `https://gate.sonnev.com/api/v1/mcp`.
- **Zero raw secrets in context:** Keep upstream OAuth tokens and API keys inside Gate's AES-256-GCM vault — never pass them into prompts or logs.
- **Verify receipts offline:** Validate SHA-256 hash chains via `GET /api/v1/audit/verify` and Ed25519 signatures against `https://gate.sonnev.com/.well-known/sonnev-gate-keys.json`.

## Links
- Live Sandbox: `https://gate.sonnev.com/demo`
- Interactive Tutorial: `https://contact.sonnev.com/tutorials#gate`
- Open-Core Note: `@sonnevhq/core`, `@sonnevhq/gate`, `@sonnevhq/mcp-proxy`, and `@sonnevhq/gate-connect` are Apache-2.0; the hosted control plane at `gate.sonnev.com` is proprietary SONNEV infrastructure.
