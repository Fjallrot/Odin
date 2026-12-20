export interface Env {
  ODIN_ROOMS: DurableObjectNamespace;
  PAIR_CODES: DurableObjectNamespace;
  OPENAI_APPS_CHALLENGE?: string;
}

const PAIR_TTL_MS = 120_000; // 2 minutes for ODIN-XXX-YYY pairing code
const AUTH_CODE_TTL_MS = 300_000; // 5 minutes for OAuth authorization code
const RPC_TIMEOUT_MS = 120_000; // Allow user time to read & click floating Ask-First card

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return new Uint8Array(buf);
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = await sha256Bytes(input);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function pkceS256(verifier: string): Promise<string> {
  const bytes = await sha256Bytes(verifier);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function generatePairingCode(): string {
  const digits = "23456789";
  const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const rand = new Uint8Array(6);
  crypto.getRandomValues(rand);
  const part1 = `${digits[rand[0] % digits.length]}${digits[rand[1] % digits.length]}${digits[rand[2] % digits.length]}`;
  const part2 = `${letters[rand[3] % letters.length]}${letters[rand[4] % letters.length]}${letters[rand[5] % letters.length]}`;
  return `ODIN-${part1}-${part2}`;
}

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id",
    "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
    ...extra,
  };
}

function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json", ...extraHeaders }),
  });
}

function bearerToken(req: Request): string | null {
  const auth = req.headers.get("Authorization") || "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return null;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isValidRedirectUri(uri: string): boolean {
  try {
    const u = new URL(uri);
    return (
      u.protocol === "https:" ||
      (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"))
    );
  } catch {
    return false;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const origin = url.origin;

    if (path === "/" || path === "/pair") {
      return new Response(PAIR_PAGE_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    if (path === "/healthz") {
      return jsonResponse({ ok: true, service: "odin-relay" });
    }

    // OpenAI Apps / Connectors domain ownership verification challenge
    if (path === "/.well-known/openai-apps-challenge") {
      const token = env.OPENAI_APPS_CHALLENGE?.trim();
      if (!token) {
        return new Response("OPENAI_APPS_CHALLENGE not configured", { status: 404 });
      }
      return new Response(token, {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    // --- OAuth 2.1 Discovery Metadata (RFC 9728 + RFC 8414) for ChatGPT & MCP Clients ---
    if (
      path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp"
    ) {
      return jsonResponse({
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ["odin"],
      });
    }

    if (
      path === "/.well-known/oauth-authorization-server" ||
      path === "/.well-known/openid-configuration"
    ) {
      return jsonResponse({
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        registration_endpoint: `${origin}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
        scopes_supported: ["odin"],
      });
    }

    // Dynamic Client Registration (RFC 7591)
    if (path === "/oauth/register" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        client_name?: string;
        redirect_uris?: string[];
      };
      const redirectUris = Array.isArray(body.redirect_uris)
        ? body.redirect_uris.filter((u) => typeof u === "string" && isValidRedirectUri(u))
        : [];
      const clientName = (body.client_name || "ChatGPT / Remote AI").toString().slice(0, 64);
      const clientId = `odin-oauth-${crypto.randomUUID()}`;

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      await idxStub.fetch("https://odin.internal/oauth-register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: clientId,
          client_name: clientName,
          redirect_uris: redirectUris,
        }),
      });

      return jsonResponse(
        {
          client_id: clientId,
          client_name: clientName,
          redirect_uris: redirectUris,
          grant_types: ["authorization_code"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
        201
      );
    }

    // OAuth 2.1 Authorization Screen (opened by ChatGPT in browser)
    if (path === "/oauth/authorize" && request.method === "GET") {
      const clientId = url.searchParams.get("client_id") || "";
      const redirectUri = url.searchParams.get("redirect_uri") || "";
      const state = url.searchParams.get("state") || "";
      const codeChallenge = url.searchParams.get("code_challenge") || "";
      const codeChallengeMethod = url.searchParams.get("code_challenge_method") || "S256";

      if (!redirectUri || !isValidRedirectUri(redirectUri)) {
        return jsonResponse({ error: "invalid_request", error_description: "Invalid redirect_uri" }, 400);
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      const lookup = await idxStub.fetch("https://odin.internal/oauth-client", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_id: clientId }),
      });
      let displayName = "ChatGPT";
      if (lookup.ok) {
        const info = (await lookup.json()) as { client_name?: string };
        if (info.client_name) displayName = info.client_name;
      }

      return new Response(
        renderOAuthPage({
          clientId,
          displayName,
          redirectUri,
          state,
          codeChallenge,
          codeChallengeMethod,
        }),
        { headers: { "Content-Type": "text/html; charset=utf-8" } }
      );
    }

    // OAuth 2.1 Authorization Submit -> consumes ODIN-XXX-YYY & pops up desktop Floating Card!
    if (path === "/oauth/authorize" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        pairing_code?: string;
        client_name?: string;
        client_id?: string;
        redirect_uri?: string;
        state?: string;
        code_challenge?: string;
      } | null;

      const rawCode = body?.pairing_code?.trim().toUpperCase();
      const redirectUri = body?.redirect_uri || "";
      const clientId = body?.client_id || "";
      const state = body?.state || "";
      const codeChallenge = body?.code_challenge || "";
      const clientName = (body?.client_name || "ChatGPT").trim().slice(0, 64);

      if (!rawCode) {
        return jsonResponse({ error: "Please enter the ODIN-XXX-YYY code from `odin pair`" }, 400);
      }
      if (!redirectUri || !isValidRedirectUri(redirectUri)) {
        return jsonResponse({ error: "Invalid OAuth redirect_uri" }, 400);
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      const lookupRes = await idxStub.fetch("https://odin.internal/consume", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: rawCode }),
      });
      if (!lookupRes.ok) {
        return jsonResponse({ error: "Pairing code is invalid, already used, or expired" }, 404);
      }

      const { device_id } = (await lookupRes.json()) as { device_id: string };
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(device_id));
      const claimRes = await roomStub.fetch("https://odin.internal/claim-pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pairing_code: rawCode,
          client_name: clientName,
          mcp_url: `${origin}/mcp`,
        }),
      });

      const claimData = (await claimRes.json().catch(() => ({}))) as {
        approved?: boolean;
        client_token?: string;
        error?: string;
      };
      if (!claimRes.ok || !claimData.approved || !claimData.client_token) {
        return jsonResponse(
          { error: claimData.error || "Pairing was denied on your Odin desktop" },
          claimRes.status || 403
        );
      }

      // Encode device_id + client_token into the OAuth Bearer token so `/mcp` routes cleanly
      const accessToken = `odn1.${device_id}.${claimData.client_token}`;
      const authCode = `odac_${crypto.randomUUID().replace(/-/g, "")}`;

      await idxStub.fetch("https://odin.internal/oauth-put-code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          auth_code: authCode,
          access_token: accessToken,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          expires_at: Date.now() + AUTH_CODE_TTL_MS,
        }),
      });

      const redir = new URL(redirectUri);
      redir.searchParams.set("code", authCode);
      if (state) redir.searchParams.set("state", state);

      return jsonResponse({ redirect_to: redir.toString() });
    }

    // OAuth 2.1 Token Exchange (PKCE S256 verified)
    if (path === "/oauth/token" && request.method === "POST") {
      const contentType = request.headers.get("Content-Type") || "";
      let params: Record<string, string> = {};
      if (contentType.includes("application/json")) {
        const raw = (await request.json().catch(() => ({}))) as Record<string, unknown>;
        for (const [k, v] of Object.entries(raw)) {
          if (typeof v === "string") params[k] = v;
        }
      } else {
        const text = await request.text();
        const usp = new URLSearchParams(text);
        usp.forEach((v, k) => {
          params[k] = v;
        });
      }

      const grantType = params.grant_type || "";
      const authCode = params.code || "";
      const redirectUri = params.redirect_uri || "";
      const codeVerifier = params.code_verifier || "";

      if (grantType !== "authorization_code" || !authCode) {
        return jsonResponse({ error: "invalid_grant", error_description: "Missing grant_type or code" }, 400);
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      const consumeRes = await idxStub.fetch("https://odin.internal/oauth-consume-code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ auth_code: authCode }),
      });

      if (!consumeRes.ok) {
        return jsonResponse({ error: "invalid_grant", error_description: "Code invalid or expired" }, 400);
      }

      const rec = (await consumeRes.json()) as {
        access_token: string;
        redirect_uri: string;
        code_challenge: string;
      };

      if (rec.redirect_uri && redirectUri && rec.redirect_uri !== redirectUri) {
        return jsonResponse({ error: "invalid_grant", error_description: "redirect_uri mismatch" }, 400);
      }

      if (rec.code_challenge) {
        if (!codeVerifier) {
          return jsonResponse({ error: "invalid_grant", error_description: "Missing code_verifier" }, 400);
        }
        const computed = await pkceS256(codeVerifier);
        if (!constantTimeEqual(computed, rec.code_challenge)) {
          return jsonResponse({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
        }
      }

      return jsonResponse({
        access_token: rec.access_token,
        token_type: "Bearer",
        scope: "odin",
      });
    }

    // 1. Local Odin daemon initializes a 2-minute one-time pairing code
    if (path === "/api/pair/init" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        device_id?: string;
        device_token_hash?: string;
      } | null;

      if (!body?.device_id || !body?.device_token_hash) {
        return jsonResponse({ error: "device_id and device_token_hash are required" }, 400);
      }

      const code = generatePairingCode();
      const expiresAt = Date.now() + PAIR_TTL_MS;

      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(body.device_id));
      const regRes = await roomStub.fetch("https://odin.internal/register-device", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_token_hash: body.device_token_hash }),
      });
      if (!regRes.ok) {
        return regRes;
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      await idxStub.fetch("https://odin.internal/put", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, device_id: body.device_id, expires_at: expiresAt }),
      });

      return jsonResponse({
        device_id: body.device_id,
        pairing_code: code,
        expires_in: Math.floor(PAIR_TTL_MS / 1000),
        pair_url: `${origin}/pair`,
        mcp_url: `${origin}/mcp`,
      });
    }

    // 2. Manual `/pair` browser claim -> triggers floating card on user's Mac/PC
    if (path === "/api/pair/claim" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        pairing_code?: string;
        client_name?: string;
      } | null;

      const rawCode = body?.pairing_code?.trim().toUpperCase();
      const clientName = (body?.client_name || "Remote AI Client").trim().slice(0, 64);
      if (!rawCode) {
        return jsonResponse({ error: "pairing_code is required" }, 400);
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      const lookupRes = await idxStub.fetch("https://odin.internal/consume", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: rawCode }),
      });

      if (!lookupRes.ok) {
        return jsonResponse({ error: "Pairing code is invalid, already used, or expired" }, 404);
      }

      const { device_id } = (await lookupRes.json()) as { device_id: string };
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(device_id));
      return roomStub.fetch("https://odin.internal/claim-pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pairing_code: rawCode,
          client_name: clientName,
          mcp_url: `${origin}/mcp/${device_id}`,
        }),
      });
    }

    // 3. Outbound WebSocket connection from local `odin daemon`
    if (path === "/ws/device") {
      const deviceId = url.searchParams.get("device_id");
      if (!deviceId) {
        return jsonResponse({ error: "device_id query param required" }, 400);
      }
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(deviceId));
      return roomStub.fetch(request);
    }

    // 4. Revoke paired client(s) from local `odin unpair`
    if (path === "/api/client/revoke" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        device_id?: string;
        client_id?: string | null;
      } | null;
      if (!body?.device_id) {
        return jsonResponse({ error: "device_id is required" }, 400);
      }
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(body.device_id));
      return roomStub.fetch("https://odin.internal/revoke-client", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: request.headers.get("Authorization") || "",
        },
        body: JSON.stringify({ client_id: body.client_id ?? null }),
      });
    }

    // 5a. Universal OAuth-protected MCP endpoint (`POST /mcp`) for ChatGPT Developer Mode!
    if (path === "/mcp" || path === "/mcp/") {
      const wwwAuth = {
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
      };
      const rawToken = bearerToken(request);
      if (!rawToken) {
        return jsonResponse({ error: "unauthorized" }, 401, wwwAuth);
      }
      // Token format: odn1.<device_id>.<client_token>
      const parts = rawToken.split(".");
      if (parts.length !== 3 || parts[0] !== "odn1" || !parts[1] || !parts[2]) {
        return jsonResponse({ error: "invalid_token" }, 401, wwwAuth);
      }
      const [, deviceId, innerToken] = parts;
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(deviceId));
      const headers = new Headers(request.headers);
      headers.set("Authorization", `Bearer ${innerToken}`);
      const forwarded = new Request(`${origin}/mcp/${deviceId}`, {
        method: request.method,
        headers,
        body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      });
      return roomStub.fetch(forwarded);
    }

    // 5b. Direct device MCP endpoint (`POST /mcp/<device_id>`)
    const mcpMatch = path.match(/^\/mcp\/([a-zA-Z0-9_-]+)$/);
    if (mcpMatch) {
      const deviceId = mcpMatch[1];
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(deviceId));
      return roomStub.fetch(request);
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};

/**
 * Single-use short-lived pairing code + OAuth 2.1 registration/code index.
 */
export class OdinPairIndex implements DurableObject {
  private state: DurableObjectState;

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/put" && request.method === "POST") {
      const { code, device_id, expires_at } = (await request.json()) as {
        code: string;
        device_id: string;
        expires_at: number;
      };
      await this.state.storage.put(`code:${code}`, { device_id, expires_at });
      return jsonResponse({ ok: true });
    }

    if (url.pathname === "/consume" && request.method === "POST") {
      const { code } = (await request.json()) as { code: string };
      const key = `code:${code}`;
      const record = await this.state.storage.get<{ device_id: string; expires_at: number }>(key);
      await this.state.storage.delete(key); // Always single-use!
      if (!record || record.expires_at < Date.now()) {
        return jsonResponse({ error: "expired_or_invalid" }, 404);
      }
      return jsonResponse({ device_id: record.device_id });
    }

    if (url.pathname === "/oauth-register" && request.method === "POST") {
      const rec = (await request.json()) as {
        client_id: string;
        client_name: string;
        redirect_uris: string[];
      };
      await this.state.storage.put(`oauth_client:${rec.client_id}`, rec);
      return jsonResponse({ ok: true });
    }

    if (url.pathname === "/oauth-client" && request.method === "POST") {
      const { client_id } = (await request.json()) as { client_id: string };
      const rec = await this.state.storage.get(`oauth_client:${client_id}`);
      if (!rec) return jsonResponse({ error: "not_found" }, 404);
      return jsonResponse(rec);
    }

    if (url.pathname === "/oauth-put-code" && request.method === "POST") {
      const rec = (await request.json()) as {
        auth_code: string;
        access_token: string;
        client_id: string;
        redirect_uri: string;
        code_challenge: string;
        expires_at: number;
      };
      await this.state.storage.put(`oauth_code:${rec.auth_code}`, rec);
      return jsonResponse({ ok: true });
    }

    if (url.pathname === "/oauth-consume-code" && request.method === "POST") {
      const { auth_code } = (await request.json()) as { auth_code: string };
      const key = `oauth_code:${auth_code}`;
      const rec = await this.state.storage.get<{
        access_token: string;
        client_id: string;
        redirect_uri: string;
        code_challenge: string;
        expires_at: number;
      }>(key);
      await this.state.storage.delete(key);
      if (!rec || rec.expires_at < Date.now()) {
        return jsonResponse({ error: "expired_or_invalid" }, 404);
      }
      return jsonResponse(rec);
    }

    return jsonResponse({ error: "not_found" }, 404);
  }
}

interface PendingWaiter {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Per-device isolated Durable Object room holding the outbound WebSocket from `odin daemon`
 * and SHA-256 hashes of authorized paired remote clients.
 */
export class OdinDeviceRoom implements DurableObject {
  private state: DurableObjectState;
  private deviceSocket: WebSocket | null = null;
  private waiters = new Map<string, PendingWaiter>();

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  private async verifyDeviceAuth(req: Request): Promise<boolean> {
    const storedHash = await this.state.storage.get<string>("device_token_hash");
    const token = bearerToken(req);
    if (!storedHash || !token) return false;
    const providedHash = await sha256Hex(token);
    return constantTimeEqual(storedHash, providedHash);
  }

  private sendToDeviceAndWait(reqId: string, payload: Record<string, unknown>, timeoutMs = RPC_TIMEOUT_MS): Promise<unknown> {
    if (!this.deviceSocket || this.deviceSocket.readyState !== WebSocket.READY_STATE_OPEN) {
      return Promise.reject(new Error("Odin desktop daemon is currently offline"));
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters.delete(reqId);
        reject(new Error("Timed out waiting for Odin desktop response"));
      }, timeoutMs);

      this.waiters.set(reqId, { resolve, reject, timer });
      try {
        this.deviceSocket!.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.waiters.delete(reqId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/register-device" && request.method === "POST") {
      const { device_token_hash } = (await request.json()) as { device_token_hash: string };
      const existing = await this.state.storage.get<string>("device_token_hash");
      if (existing && !constantTimeEqual(existing, device_token_hash)) {
        return jsonResponse({ error: "Device ID already registered with a different key" }, 403);
      }
      if (!existing) {
        await this.state.storage.put("device_token_hash", device_token_hash);
      }
      return jsonResponse({ ok: true });
    }

    if (url.pathname === "/ws/device") {
      const ok = await this.verifyDeviceAuth(request);
      if (!ok) {
        return jsonResponse({ error: "Unauthorized device token" }, 401);
      }

      const upgrade = request.headers.get("Upgrade");
      if (!upgrade || upgrade.toLowerCase() !== "websocket") {
        return jsonResponse({ error: "Expected WebSocket upgrade" }, 426);
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      server.accept();

      if (this.deviceSocket && this.deviceSocket.readyState === WebSocket.READY_STATE_OPEN) {
        try {
          this.deviceSocket.close(1000, "Replaced by newer Odin daemon session");
        } catch {
          // ignore
        }
      }
      this.deviceSocket = server;

      server.addEventListener("message", (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as {
            type?: string;
            req_id?: string;
            [k: string]: unknown;
          };
          if (msg.type === "ping") {
            server.send(JSON.stringify({ type: "pong" }));
            return;
          }
          if (msg.req_id && this.waiters.has(msg.req_id)) {
            const waiter = this.waiters.get(msg.req_id)!;
            clearTimeout(waiter.timer);
            this.waiters.delete(msg.req_id);
            waiter.resolve(msg);
          }
        } catch {
          // ignore malformed frames
        }
      });

      const cleanup = () => {
        if (this.deviceSocket === server) {
          this.deviceSocket = null;
        }
        for (const [id, waiter] of this.waiters.entries()) {
          clearTimeout(waiter.timer);
          waiter.reject(new Error("Odin desktop disconnected"));
          this.waiters.delete(id);
        }
      };
      server.addEventListener("close", cleanup);
      server.addEventListener("error", cleanup);

      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname === "/claim-pair" && request.method === "POST") {
      const { pairing_code, client_name, mcp_url } = (await request.json()) as {
        pairing_code: string;
        client_name: string;
        mcp_url: string;
      };
      const reqId = crypto.randomUUID();
      try {
        const reply = (await this.sendToDeviceAndWait(
          reqId,
          {
            type: "pair_request",
            req_id: reqId,
            pairing_code,
            client_name,
          },
          90_000
        )) as {
          approved?: boolean;
          reason?: string;
          client_id?: string;
          client_token?: string;
          token_hash?: string;
        };

        if (!reply.approved || !reply.client_id || !reply.client_token || !reply.token_hash) {
          return jsonResponse(
            { error: reply.reason || "Pairing denied on Odin desktop" },
            403
          );
        }

        await this.state.storage.put(`client:${reply.client_id}`, {
          client_id: reply.client_id,
          name: client_name,
          token_hash: reply.token_hash,
          created_at: Date.now(),
        });

        return jsonResponse({
          approved: true,
          client_id: reply.client_id,
          client_token: reply.client_token,
          mcp_url,
        });
      } catch (err) {
        return jsonResponse(
          { error: err instanceof Error ? err.message : "Pairing failed" },
          503
        );
      }
    }

    if (url.pathname === "/revoke-client" && request.method === "POST") {
      const ok = await this.verifyDeviceAuth(request);
      if (!ok) return jsonResponse({ error: "Unauthorized" }, 401);

      const { client_id } = (await request.json()) as { client_id: string | null };
      if (client_id) {
        await this.state.storage.delete(`client:${client_id}`);
      } else {
        const list = await this.state.storage.list({ prefix: "client:" });
        await this.state.storage.delete(Array.from(list.keys()));
      }
      return jsonResponse({ ok: true });
    }

    if (url.pathname.startsWith("/mcp/")) {
      const wwwAuth = {
        "WWW-Authenticate": `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource"`,
      };
      if (request.method === "GET") {
        return jsonResponse({
          service: "odin-relay",
          online: Boolean(this.deviceSocket && this.deviceSocket.readyState === WebSocket.READY_STATE_OPEN),
        });
      }
      if (request.method !== "POST") {
        return jsonResponse({ error: "Method not allowed" }, 405);
      }

      const token = bearerToken(request);
      if (!token) {
        return jsonResponse({ error: "Missing Authorization: Bearer <token>" }, 401, wwwAuth);
      }
      const tokenHash = await sha256Hex(token);

      const clients = await this.state.storage.list<{
        client_id: string;
        name: string;
        token_hash: string;
      }>({ prefix: "client:" });
      let matchedClientId: string | null = null;
      for (const rec of clients.values()) {
        if (constantTimeEqual(rec.token_hash, tokenHash)) {
          matchedClientId = rec.client_id;
          break;
        }
      }
      if (!matchedClientId) {
        return jsonResponse({ error: "Invalid or revoked Odin client token" }, 401, wwwAuth);
      }

      const rpcPayload = await request.json().catch(() => null);
      if (!rpcPayload || typeof rpcPayload !== "object") {
        return jsonResponse(
          { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
          400
        );
      }

      if (!("id" in rpcPayload) || (rpcPayload as { id?: unknown }).id === undefined) {
        return new Response(null, { status: 202, headers: corsHeaders() });
      }

      const reqId = crypto.randomUUID();
      try {
        const reply = (await this.sendToDeviceAndWait(reqId, {
          type: "mcp_request",
          req_id: reqId,
          client_id: matchedClientId,
          token_hash: tokenHash,
          rpc: rpcPayload,
        })) as { rpc_response?: unknown };

        return jsonResponse(reply.rpc_response ?? { jsonrpc: "2.0", id: null, result: {} });
      } catch (err) {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: (rpcPayload as { id?: unknown }).id ?? null,
            error: {
              code: -32000,
              message: err instanceof Error ? err.message : "Odin relay error",
            },
          },
          503
        );
      }
    }

    return jsonResponse({ error: "Not found" }, 404);
  }
}

function renderOAuthPage(opts: {
  clientId: string;
  displayName: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: string;
}): string {
  const safeName = escapeHtml(opts.displayName);
  const payload = JSON.stringify({
    client_id: opts.clientId,
    client_name: opts.displayName,
    redirect_uri: opts.redirectUri,
    state: opts.state,
    code_challenge: opts.codeChallenge,
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Connect ${safeName} to Odin</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f5f5f7; --card: #ffffff; --border: rgba(0,0,0,0.12);
      --text: #1c1c1e; --muted: #6e6e73; --accent: #007aff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #111216; --card: #1c1e24; --border: rgba(255,255,255,0.12);
        --text: #f5f5f7; --muted: #8e8e93; --accent: #0a84ff;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, system-ui, sans-serif;
      background: var(--bg); color: var(--text); padding: 20px;
    }
    .box {
      width: 100%; max-width: 430px; background: var(--card);
      border: 1px solid var(--border); border-radius: 16px; padding: 24px;
    }
    h1 { margin: 0 0 6px; font-size: 1.25rem; }
    p { margin: 0 0 18px; color: var(--muted); font-size: 0.9rem; line-height: 1.5; }
    label { display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 6px; }
    input {
      width: 100%; padding: 11px 12px; border-radius: 10px; font-size: 1rem;
      border: 1px solid var(--border); background: transparent; color: var(--text);
      margin-bottom: 14px; font-family: ui-monospace, Menlo, monospace; text-transform: uppercase;
    }
    button {
      width: 100%; padding: 11px; border: none; border-radius: 10px;
      background: var(--accent); color: #fff; font-weight: 600; font-size: 0.95rem; cursor: pointer;
    }
    button:disabled { opacity: 0.6; cursor: wait; }
    .err { color: #ef4444; margin-top: 12px; font-size: 0.85rem; }
  </style>
</head>
<body>
  <div class="box">
    <h1>◉ Connect ${safeName} to Odin</h1>
    <p>Run <code>odin pair</code> on your computer, enter the 2-minute code below, and click <strong>Approve Pairing</strong> on the floating card on your screen.</p>
    <label for="code">Odin Pairing Code</label>
    <input id="code" placeholder="ODIN-482-K9P" autocomplete="off" autofocus />
    <button id="btn" onclick="submitPair()">Pair &amp; Connect ${safeName}</button>
    <div id="err" class="err"></div>
  </div>
  <script>
    const oauthParams = ${payload};
    async function submitPair() {
      const btn = document.getElementById('btn');
      const err = document.getElementById('err');
      err.textContent = '';
      btn.disabled = true;
      btn.textContent = 'Check your computer to Approve…';
      try {
        const res = await fetch('/oauth/authorize', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...oauthParams,
            pairing_code: document.getElementById('code').value.trim()
          })
        });
        const data = await res.json();
        if (!res.ok || !data.redirect_to) throw new Error(data.error || 'Pairing failed');
        window.location.href = data.redirect_to;
      } catch (e) {
        err.textContent = e.message;
        btn.disabled = false;
        btn.textContent = 'Pair & Connect ${safeName}';
      }
    }
  </script>
</body>
</html>`;
}

const PAIR_PAGE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Pair with Odin</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f5f5f7; --card: #ffffff; --border: rgba(0,0,0,0.12);
      --text: #1c1c1e; --muted: #6e6e73; --accent: #007aff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #111216; --card: #1c1e24; --border: rgba(255,255,255,0.12);
        --text: #f5f5f7; --muted: #8e8e93; --accent: #0a84ff;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, system-ui, sans-serif;
      background: var(--bg); color: var(--text); padding: 20px;
    }
    .box {
      width: 100%; max-width: 440px; background: var(--card);
      border: 1px solid var(--border); border-radius: 16px; padding: 24px;
    }
    h1 { margin: 0 0 6px; font-size: 1.3rem; }
    p { margin: 0 0 18px; color: var(--muted); font-size: 0.9rem; line-height: 1.5; }
    .tip {
      padding: 12px; border-radius: 10px; border: 1px solid var(--border);
      font-size: 0.84rem; margin-bottom: 16px; line-height: 1.5;
    }
    code { font-family: ui-monospace, Menlo, monospace; }
    label { display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 6px; }
    input {
      width: 100%; padding: 10px 12px; border-radius: 10px; font-size: 0.95rem;
      border: 1px solid var(--border); background: transparent; color: var(--text);
      margin-bottom: 14px; font-family: ui-monospace, Menlo, monospace;
    }
    button {
      width: 100%; padding: 11px; border: none; border-radius: 10px;
      background: var(--accent); color: #fff; font-weight: 600; font-size: 0.95rem; cursor: pointer;
    }
    button:disabled { opacity: 0.6; cursor: wait; }
    .out {
      margin-top: 16px; padding: 12px; border-radius: 10px;
      border: 1px solid var(--border); font-size: 0.82rem; display: none;
      word-break: break-all; font-family: ui-monospace, Menlo, monospace;
    }
    .err { color: #ef4444; margin-top: 12px; font-size: 0.85rem; }
  </style>
</head>
<body>
  <div class="box">
    <h1>◉ Pair Remote AI with Odin</h1>
    <div class="tip">
      <strong>Using ChatGPT?</strong><br>
      In ChatGPT → <strong>Settings → Apps &amp; Connectors → Developer Mode → Create</strong>, paste:<br>
      <code>https://odin-relay.fjallrot.com/mcp</code><br>
      Select <strong>OAuth</strong> — ChatGPT will open the pairing screen automatically!
    </div>
    <p>For manual Bearer-token MCP clients, enter your 2-minute code from <code>odin pair</code> below:</p>
    <label for="code">Pairing Code</label>
    <input id="code" placeholder="ODIN-482-K9P" autocomplete="off" />
    <label for="name">Client Name</label>
    <input id="name" value="Remote MCP Client" />
    <button id="btn" onclick="claim()">Request Pairing</button>
    <div id="err" class="err"></div>
    <div id="out" class="out"></div>
  </div>
  <script>
    async function claim() {
      const btn = document.getElementById('btn');
      const err = document.getElementById('err');
      const out = document.getElementById('out');
      err.textContent = ''; out.style.display = 'none';
      btn.disabled = true; btn.textContent = 'Check your computer to Approve…';
      try {
        const res = await fetch('/api/pair/claim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairing_code: document.getElementById('code').value.trim(),
            client_name: document.getElementById('name').value.trim() || 'Remote MCP Client'
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Pairing failed');
        out.style.display = 'block';
        out.innerHTML =
          '<strong>Paired!</strong><br><br>' +
          '<strong>MCP URL:</strong><br>' + data.mcp_url + '<br><br>' +
          '<strong>Bearer Token (shown once):</strong><br>' + data.client_token;
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.disabled = false; btn.textContent = 'Request Pairing';
      }
    }
  </script>
</body>
</html>`;
