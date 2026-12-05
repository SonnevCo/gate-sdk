# @sonnevhq/gate

> **Deterministic Execution Barrier & Tamper-Evident Audit Ledger for Autonomous AI Agents.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`@sonnevhq/gate` is the official TypeScript SDK for **SONNEV Gate**. It intercepts tool execution calls from autonomous LLM agents (LangChain, OpenAI Agents, CrewAI, Vercel AI SDK), evaluates arguments against deterministic policy rules, halts critical actions for human-in-the-loop authorization, and records every request in a tamper-evident SHA-256 hash-chained audit ledger.

---

## Key Capabilities

- **Fail-Closed Execution Barrier**: Any network partition, policy mismatch, or rate limit fails closed. The tool never executes unless explicitly allowed.
- **Human-in-the-Loop Approval Queue**: High-value disbursements, database mutations, or sensitive API calls pause until signed off by an authorized operator in the Gate Dashboard.
- **Client Boundary Interception & Gateway Proxy Modes**: Wrap functions in-process for sub-millisecond evaluation, or route credentials behind Gate Proxy so autonomous agents never touch raw downstream secrets.
- **Customer-Defined Verification Hooks**: Inject secondary confirmation logic (e.g. verifying database state, bank webhooks, or balance thresholds) before reporting completion.
- **Tamper-Evident SHA-256 Audit Ledger**: Every action, policy evaluation, and operator decision is recorded in an unbroken cryptographic hash chain.

---

## Installation

```bash
npm install @sonnevhq/gate
# or
pnpm add @sonnevhq/gate
```

---

## Quickstart

### 1. Initialize the Gate Client

```typescript
import { SonnevGate } from "@sonnevhq/gate";

const gate = new SonnevGate({
  endpoint: process.env.SONNEV_GATE_URL || "https://gate.sonnev.com",
  apiKey: process.env.SONNEV_GATE_API_KEY, // Agent API Key starting with sg_...
});
```

### 2. Guard Tools with `gate.wrap`

Wrap your raw tool execution logic with Gate's deterministic wrapper:

```typescript
// Define your underlying tool logic (e.g., Stripe, Twilio, SQL, Cloud APIs)
async function executeStripeTransfer(params: {
  amount: number;
  recipient: string;
}) {
  return await stripe.transfers.create({
    amount: params.amount,
    currency: "usd",
    destination: params.recipient,
  });
}

// Wrap with Gate fail-closed barrier
export const sendPaymentTool = gate.wrap(
  executeStripeTransfer,
  {
    tool: "send_payment",
    action: "transfer",
    pollIntervalMs: 2000,       // Polling frequency while pending operator approval
    approvalTimeoutMs: 15 * 60 * 1000, // 15-minute timeout window before auto-rejecting
    // Optional: Customer-defined verification hook
    verify: async (output) => {
      return Boolean(output && output.id);
    },
  }
);

// Agent invokes the guarded tool normally:
const result = await sendPaymentTool({
  amount: 250, // <= $500 executes immediately according to policy
  recipient: "acct_1234567890",
});
```

---

## What Happens When Human Approval is Required?

When an action exceeds automated thresholds (e.g., wiring `$2,850` when the policy ceiling is `$500`):

1. **Gate Gateway Halts Execution**: The gateway records the request and marks it `pending_approval`.
2. **Notification Dispatched**: Real-time notifications (Resend Email & Webhooks) alert operators.
3. **SDK Polls**: The `sendPaymentTool` promise pauses execution, periodically polling Gate until decision.
4. **Operator Approves or Rejects**:
   - If **Approved**: The promise resolves and executes the underlying function.
   - If **Rejected or Expired**: The promise throws an `ApprovalRejectedError` or `ApprovalTimeoutError` and execution is cancelled.

---

## Direct Gateway API Inspection

You can also interact directly with the Gateway API if you are building custom language adapters:

- `POST /api/v1/actions/check`: Check action and evaluate against policies.
- `POST /api/v1/actions/:id/result`: Report execution output and duration.
- `GET /api/v1/actions/:id`: Check status of pending approval.
- `GET /api/v1/audit/verify`: Verify the integrity of the SHA-256 hash chain.

---

## License

Apache-2.0 © [SONNEV](https://sonnev.com)
