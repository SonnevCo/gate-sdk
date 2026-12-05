export type GatePermissionLevel =
  | "FULL_ACCESS"
  | "READ_WRITE"
  | "READ_ONLY"
  | "CUSTOM_ACTIONS"
  | "NO_ACCESS";

export interface RequestedAppConfig {
  provider: string;
  permissionLevel: GatePermissionLevel;
  actions?: string[];
  reason?: string;
}

export interface GateConnectConfig {
  gateUrl?: string;
  clientId: string;
  redirectUri: string;
  productName?: string;
  productLogoUrl?: string;
  requestedApps: RequestedAppConfig[];
  state?: string;
  onSuccess?: (result: { sessionId: string; connectUrl: string; state: string }) => void;
  onError?: (error: Error) => void;
}

export interface ConnectSessionResponse {
  sessionId: string;
  state: string;
  connectUrl: string;
  expiresAt: string;
}

/**
 * Initiates a server-side SONNEV Gate Connect authorization session.
 * Never requests or receives raw user OAuth/API credentials.
 */
export async function createConnectSession(
  config: GateConnectConfig
): Promise<ConnectSessionResponse> {
  const baseUrl = (config.gateUrl || "https://gate.sonnev.com").replace(/\/+$/, "");
  const res = await fetch(`${baseUrl}/api/v1/connect/sessions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      clientId: config.clientId,
      redirectUri: config.redirectUri,
      state: config.state,
      requestedApps: config.requestedApps,
    }),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Failed to create Gate Connect session (${res.status})`);
    config.onError?.(err);
    throw err;
  }

  config.onSuccess?.({
    sessionId: data.sessionId,
    connectUrl: data.connectUrl,
    state: data.state,
  });

  return data as ConnectSessionResponse;
}

/**
 * Launches the hosted SONNEV Gate Connect consent experience in a browser window/redirect.
 */
export async function openGateConnect(
  config: GateConnectConfig,
  mode: "redirect" | "popup" = "redirect"
): Promise<ConnectSessionResponse> {
  const session = await createConnectSession(config);
  if (typeof window !== "undefined") {
    if (mode === "popup") {
      window.open(session.connectUrl, "sonnev-gate-connect", "width=540,height=720,noopener");
    } else {
      window.location.href = session.connectUrl;
    }
  }
  return session;
}

/**
 * Registers the framework-independent `<sonnev-gate-connect>` Web Component
 * usable in plain HTML, React, Vue, and Svelte.
 */
export function registerGateConnectElement(): void {
  if (typeof window === "undefined" || typeof customElements === "undefined") return;
  if (customElements.get("sonnev-gate-connect")) return;

  class SonnevGateConnectElement extends HTMLElement {
    connectedCallback() {
      const label = this.getAttribute("label") || "Connect with SONNEV Gate";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = label;
      btn.style.cssText =
        "padding:10px 18px;border-radius:999px;background:#F5F1EA;color:#0A0B0D;font-weight:600;font-size:13px;border:none;cursor:pointer;";
      btn.addEventListener("click", async () => {
        try {
          const clientId = this.getAttribute("client-id") || "";
          const redirectUri = this.getAttribute("redirect-uri") || window.location.href;
          const gateUrl = this.getAttribute("gate-url") || "https://gate.sonnev.com";
          const providersRaw = this.getAttribute("providers") || "gmail:READ_ONLY";
          const requestedApps: RequestedAppConfig[] = providersRaw
            .split(",")
            .map((entry) => entry.trim())
            .filter(Boolean)
            .map((entry) => {
              const [provider, level] = entry.split(":");
              return {
                provider: provider.trim(),
                permissionLevel: (level?.trim() as GatePermissionLevel) || "READ_ONLY",
              };
            });
          const session = await openGateConnect({ clientId, redirectUri, gateUrl, requestedApps });
          this.dispatchEvent(new CustomEvent("gate-connect:session", { detail: session }));
        } catch (err: any) {
          this.dispatchEvent(new CustomEvent("gate-connect:error", { detail: err }));
        }
      });
      this.innerHTML = "";
      this.appendChild(btn);
    }
  }

  customElements.define("sonnev-gate-connect", SonnevGateConnectElement);
}
