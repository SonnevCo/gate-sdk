# @sonnevhq/gate-connect

Embeddable hosted authorization and consent SDK for **SONNEV Gate** (`https://gate.sonnev.com`).

Launch a scoped, revocable consent flow from React, Vue, Svelte, plain HTML, or Web Components without ever handling raw user OAuth tokens or API keys.

## Install

```bash
pnpm add @sonnevhq/gate-connect
# or
npm install @sonnevhq/gate-connect
```

## Quick Start (JS / TS)

```ts
import { openGateConnect } from "@sonnevhq/gate-connect";

await openGateConnect({
  clientId: "your_connect_client_id",
  redirectUri: "https://yourapp.com/gate/callback",
  requestedApps: [
    { provider: "gmail", permissionLevel: "READ_ONLY", reason: "Summarize inbox" },
    { provider: "github", permissionLevel: "READ_WRITE", reason: "Open pull requests" },
  ],
});
```

## Web Component (HTML / Vue / Svelte / React)

```html
<sonnev-gate-connect
  client-id="your_connect_client_id"
  redirect-uri="https://yourapp.com/gate/callback"
  providers="gmail:READ_ONLY,slack:READ_WRITE"
  label="Connect with SONNEV Gate"
></sonnev-gate-connect>
```

```ts
import { registerGateConnectElement } from "@sonnevhq/gate-connect";
registerGateConnectElement();
```
