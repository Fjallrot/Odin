export interface Env {
  ODIN_ROOMS: DurableObjectNamespace;
  PAIR_CODES: DurableObjectNamespace;
  OPENAI_APPS_CHALLENGE?: string;
  DEMO_REVIEWER_USER?: string;
  DEMO_REVIEWER_PASS?: string;
}

const PAIR_TTL_MS = 120_000; // 2 minutes for pairing code
const AUTH_CODE_TTL_MS = 300_000; // 5 minutes for OAuth authorization code
const RATE_WINDOW_MS = 60_000; // 1 minute abuse-prevention sliding window
const OAUTH_CLIENT_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days for DCR client registrations
const SWEEP_DELAY_MS = 5 * 60_000; // 5-minute Durable Object alarm sweep for expired records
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
  const digits = "0123456789";
  const rand = new Uint8Array(6);
  crypto.getRandomValues(rand);
  let out = "";
  for (let i = 0; i < 6; i++) {
    out += digits[rand[i] % 10];
  }
  return out;
}

function normalizePairingCode(raw: string): string {
  const cleaned = raw.trim().toUpperCase().replace(/[\s-]+/g, "");
  return cleaned;
}

function formatPairingCode(code: string): string {
  const clean = normalizePairingCode(code);
  if (/^\d{6}$/.test(clean)) {
    return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  }
  return code.trim().toUpperCase();
}

function securityHeaders(): Record<string, string> {
  return {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  };
}

function htmlResponse(html: string, status = 200, extraConnectSrc = ""): Response {
  const connectSrc = extraConnectSrc ? `'self' ${extraConnectSrc}` : "'self'";
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        `default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src ${connectSrc}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
      ...securityHeaders(),
    },
  });
}

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id",
    "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id",
    ...securityHeaders(),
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
      const prefillCode = (url.searchParams.get("code") || "").trim().toUpperCase().slice(0, 24);
      return htmlResponse(renderPairPage(origin, prefillCode));
    }

    if (path === "/remote") {
      const wsOrigin = origin.replace(/^http/, "ws");
      return htmlResponse(renderRemoteAppPage(origin), 200, wsOrigin);
    }

    if (path === "/remote-manifest.json") {
      return jsonResponse({
        name: "Odin Remote",
        short_name: "Odin",
        description: "Approve AI actions, pause Odin, or undo edits from your phone",
        start_url: "/remote",
        scope: "/",
        display: "standalone",
        background_color: "#111216",
        theme_color: "#111216",
        icons: [
          {
            src: "/icon.svg",
            sizes: "any",
            type: "image/svg+xml",
            purpose: "any maskable",
          },
        ],
      });
    }

    if (path === "/icon.svg") {
      return new Response(ODIN_ICON_SVG, {
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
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

    // --- OAuth 2.1 Discovery Metadata (RFC 9728 + RFC 8414 + OIDC) for ChatGPT & MCP Clients ---
    if (
      path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp"
    ) {
      return jsonResponse({
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ["odin", "offline_access"],
      });
    }

    if (
      path === "/.well-known/oauth-authorization-server" ||
      path === "/.well-known/oauth-authorization-server/mcp" ||
      path === "/.well-known/openid-configuration" ||
      path === "/.well-known/openid-configuration/mcp"
    ) {
      return jsonResponse({
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        registration_endpoint: `${origin}/oauth/register`,
        jwks_uri: `${origin}/.well-known/jwks.json`,
        response_types_supported: ["code"],
        response_modes_supported: ["query"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        client_id_metadata_document_supported: true,
        token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
        scopes_supported: ["odin", "offline_access"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
      });
    }

    if (path === "/.well-known/jwks.json") {
      return jsonResponse({ keys: [] });
    }

    // Dynamic Client Registration (RFC 7591)
    if (path === "/oauth/register" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        client_name?: string;
        redirect_uris?: string[];
        token_endpoint_auth_method?: string;
        grant_types?: string[];
        response_types?: string[];
      };
      const redirectUris = Array.isArray(body.redirect_uris)
        ? body.redirect_uris.filter((u) => typeof u === "string" && isValidRedirectUri(u))
        : [];
      const clientName = (body.client_name || "ChatGPT / Remote AI").toString().slice(0, 64);
      const clientId = `odin-oauth-${crypto.randomUUID()}`;
      const requestedAuth = body.token_endpoint_auth_method || "none";
      const authMethod = ["none", "client_secret_post", "client_secret_basic"].includes(requestedAuth)
        ? requestedAuth
        : "none";
      const clientSecret =
        authMethod === "none" ? undefined : `odcs_${crypto.randomUUID().replace(/-/g, "")}`;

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

      console.log("[oauth/register]", clientName, authMethod, redirectUris.length);
      return jsonResponse(
        {
          client_id: clientId,
          ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
          client_id_issued_at: Math.floor(Date.now() / 1000),
          client_name: clientName,
          redirect_uris: redirectUris,
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: authMethod,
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
      const autoCode = url.searchParams.get("auto_code") || "";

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

      return htmlResponse(
        renderOAuthPage({
          clientId,
          displayName,
          redirectUri,
          state,
          codeChallenge,
          codeChallengeMethod,
          autoCode,
          demoEnabled: Boolean(env.DEMO_REVIEWER_PASS?.trim()),
        }),
        200,
        "http://127.0.0.1:47391"
      );
    }

    // OAuth 2.1 Authorization Submit -> consumes pairing code (or verified Reviewer Demo credentials)
    if (path === "/oauth/authorize" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        pairing_code?: string;
        demo_username?: string;
        demo_password?: string;
        client_name?: string;
        client_id?: string;
        redirect_uri?: string;
        state?: string;
        code_challenge?: string;
      } | null;

      const rawCode = normalizePairingCode(body?.pairing_code || "");
      const demoUser = (body?.demo_username || "").trim().toLowerCase();
      const demoPass = (body?.demo_password || "").trim();
      const redirectUri = body?.redirect_uri || "";
      const clientId = body?.client_id || "";
      const state = body?.state || "";
      const codeChallenge = body?.code_challenge || "";
      const clientName = (body?.client_name || "ChatGPT").trim().slice(0, 64);

      if (!redirectUri || !isValidRedirectUri(redirectUri)) {
        return jsonResponse({ error: "Invalid OAuth redirect_uri" }, 400);
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
      const rateRes = await idxStub.fetch("https://odin.internal/check-rate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: clientIp }),
      });
      if (!rateRes.ok) {
        return jsonResponse(
          { error: "Too many sign-in attempts — wait 1 minute and try again." },
          429,
          { "Retry-After": "60" }
        );
      }

      // Isolated Reviewer Demo Sandbox login (for OpenAI / MCP directory reviewers without desktop install)
      if (demoUser || demoPass) {
        const expectedPass = env.DEMO_REVIEWER_PASS?.trim() || "";
        const expectedUser = (env.DEMO_REVIEWER_USER?.trim() || "reviewer@fjallrot.com").toLowerCase();
        if (!expectedPass || !constantTimeEqual(demoUser, expectedUser) || !constantTimeEqual(demoPass, expectedPass)) {
          return jsonResponse({ error: "Invalid reviewer demo username or password" }, 401);
        }
        const demoToken = await sha256Hex(`odin-demo-v1:${expectedPass}`);
        const accessToken = `odn1.demo_sandbox.${demoToken}`;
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

      if (!rawCode) {
        return jsonResponse({ error: "Please enter the 6-digit code from Odin" }, 400);
      }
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
      const refreshToken = params.refresh_token || "";
      const redirectUri = params.redirect_uri || "";
      const codeVerifier = params.code_verifier || "";

      if (grantType === "refresh_token") {
        if (!refreshToken.startsWith("odrf.")) {
          return jsonResponse({ error: "invalid_grant", error_description: "Invalid refresh_token" }, 400);
        }
        const restoredAccess = `odn1.${refreshToken.slice(5)}`;
        console.log("[oauth/token] refreshed bearer token");
        return jsonResponse(
          {
            access_token: restoredAccess,
            refresh_token: refreshToken,
            token_type: "Bearer",
            expires_in: 3600,
            scope: "odin offline_access",
          },
          200,
          { "Cache-Control": "no-store", Pragma: "no-cache" }
        );
      }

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

      const issuedRefresh = rec.access_token.startsWith("odn1.")
        ? `odrf.${rec.access_token.slice(5)}`
        : undefined;
      console.log("[oauth/token] issued bearer token");
      return jsonResponse(
        {
          access_token: rec.access_token,
          ...(issuedRefresh ? { refresh_token: issuedRefresh } : {}),
          token_type: "Bearer",
          expires_in: 3600,
          scope: "odin offline_access",
        },
        200,
        { "Cache-Control": "no-store", Pragma: "no-cache" }
      );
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

    // 2. Manual `/pair`, Phone Remote, or `odin link` claim -> triggers floating card on user's Mac/PC
    if (path === "/api/pair/claim" && request.method === "POST") {
      const body = (await request.json().catch(() => null)) as {
        pairing_code?: string;
        client_name?: string;
        client_pub_key?: string;
        use_qr_secret?: boolean;
        client_instance_id?: string;
      } | null;

      const rawCode = normalizePairingCode(body?.pairing_code || "");
      const clientName = (body?.client_name || "Remote AI Client").trim().slice(0, 64);
      if (!rawCode) {
        return jsonResponse({ error: "pairing_code is required" }, 400);
      }

      const idxStub = env.PAIR_CODES.get(env.PAIR_CODES.idFromName("global"));
      const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
      const rateRes = await idxStub.fetch("https://odin.internal/check-rate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: clientIp }),
      });
      if (!rateRes.ok) {
        return jsonResponse(
          { error: "Too many pairing attempts — wait 1 minute and try again." },
          429,
          { "Retry-After": "60" }
        );
      }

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
          device_id,
          pairing_code: rawCode,
          client_name: clientName,
          client_pub_key: typeof body?.client_pub_key === "string" ? body.client_pub_key.slice(0, 200) : undefined,
          use_qr_secret: Boolean(body?.use_qr_secret),
          client_instance_id:
            typeof body?.client_instance_id === "string"
              ? body.client_instance_id.trim().slice(0, 64)
              : undefined,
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

    // 3b. Instant-push WebSocket for Phone Remote PWA (zero idle polling!)
    if (path.startsWith("/ws/remote/")) {
      const deviceId = path.slice("/ws/remote/".length).split("/")[0];
      if (!deviceId) {
        return jsonResponse({ error: "Missing device_id" }, 400);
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
      if (request.method === "DELETE") {
        return new Response(null, { status: 204, headers: corsHeaders() });
      }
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
      if (deviceId === "demo_sandbox") {
        const expectedPass = env.DEMO_REVIEWER_PASS?.trim() || "";
        if (!expectedPass) {
          return jsonResponse({ error: "invalid_token" }, 401, wwwAuth);
        }
        const expectedToken = await sha256Hex(`odin-demo-v1:${expectedPass}`);
        if (!constantTimeEqual(innerToken, expectedToken)) {
          return jsonResponse({ error: "invalid_token" }, 401, wwwAuth);
        }
        return handleDemoMcp(request);
      }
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

    // 6. Phone Remote Controller API (`POST /api/remote/<device_id>`)
    const remoteMatch = path.match(/^\/api\/remote\/([a-zA-Z0-9_-]+)$/);
    if (remoteMatch && request.method === "POST") {
      const deviceId = remoteMatch[1];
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

  private async scheduleSweep(delayMs = SWEEP_DELAY_MS): Promise<void> {
    const existing = await this.state.storage.getAlarm();
    const target = Date.now() + delayMs;
    if (existing === null || existing > target + 10_000) {
      await this.state.storage.setAlarm(target);
    }
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const toDelete: string[] = [];
    let hasShortLived = false;
    let hasClients = false;

    const codes = await this.state.storage.list<{ device_id: string; expires_at: number }>({
      prefix: "code:",
    });
    const activeCodes = await this.state.storage.list<string>({ prefix: "active_code:" });
    const expiredCodes = new Set<string>();
    for (const [k, rec] of codes.entries()) {
      if (!rec || rec.expires_at <= now) {
        toDelete.push(k);
        expiredCodes.add(k.slice("code:".length));
      } else {
        hasShortLived = true;
      }
    }
    for (const [k, codeVal] of activeCodes.entries()) {
      if (expiredCodes.has(codeVal) || !codes.has(`code:${codeVal}`)) {
        toDelete.push(k);
      }
    }

    const authCodes = await this.state.storage.list<{ expires_at: number }>({
      prefix: "oauth_code:",
    });
    for (const [k, rec] of authCodes.entries()) {
      if (!rec || rec.expires_at <= now) {
        toDelete.push(k);
      } else {
        hasShortLived = true;
      }
    }

    const rateLimits = await this.state.storage.list<number[]>({ prefix: "rl:" });
    for (const [k, timestamps] of rateLimits.entries()) {
      const recent = Array.isArray(timestamps)
        ? timestamps.filter((ts) => now - ts < RATE_WINDOW_MS)
        : [];
      if (recent.length === 0) {
        toDelete.push(k);
      } else {
        hasShortLived = true;
      }
    }

    const clients = await this.state.storage.list<{ created_at?: number }>({
      prefix: "oauth_client:",
    });
    for (const [k, rec] of clients.entries()) {
      if (!rec || typeof rec.created_at !== "number" || now - rec.created_at > OAUTH_CLIENT_TTL_MS) {
        toDelete.push(k);
      } else {
        hasClients = true;
      }
    }

    if (toDelete.length > 0) {
      // Durable Object storage.delete accepts up to 128 keys per batch
      for (let i = 0; i < toDelete.length; i += 128) {
        await this.state.storage.delete(toDelete.slice(i, i + 128));
      }
    }

    if (hasShortLived) {
      await this.state.storage.setAlarm(Date.now() + SWEEP_DELAY_MS);
    } else if (hasClients) {
      await this.state.storage.setAlarm(Date.now() + 24 * 60 * 60 * 1000);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/put" && request.method === "POST") {
      const { code, device_id, expires_at } = (await request.json()) as {
        code: string;
        device_id: string;
        expires_at: number;
      };
      // Invalidate any previous unexpired pairing code for this same computer
      const prevCode = await this.state.storage.get<string>(`active_code:${device_id}`);
      if (prevCode && prevCode !== code) {
        await this.state.storage.delete(`code:${prevCode}`);
      }
      await this.state.storage.put(`active_code:${device_id}`, code);
      await this.state.storage.put(`code:${code}`, { device_id, expires_at });
      await this.scheduleSweep();
      return jsonResponse({ ok: true });
    }

    if (url.pathname === "/consume" && request.method === "POST") {
      const { code } = (await request.json()) as { code: string };
      const key = `code:${code}`;
      const record = await this.state.storage.get<{ device_id: string; expires_at: number }>(key);
      await this.state.storage.delete(key); // Always single-use!
      if (record) {
        const active = await this.state.storage.get<string>(`active_code:${record.device_id}`);
        if (active === code) {
          await this.state.storage.delete(`active_code:${record.device_id}`);
        }
      }
      if (!record || record.expires_at < Date.now()) {
        return jsonResponse({ error: "expired_or_invalid" }, 404);
      }
      return jsonResponse({ device_id: record.device_id });
    }

    if (url.pathname === "/check-rate" && request.method === "POST") {
      const { ip } = (await request.json()) as { ip: string };
      // Hash IP before writing to storage so raw client IP addresses are never persisted
      const ipHash = await sha256Hex(`odin-rl-v1:${ip || "unknown"}`);
      const key = `rl:${ipHash}`;
      const now = Date.now();
      const maxAttempts = 6;
      const existing = (await this.state.storage.get<number[]>(key)) || [];
      const recent = existing.filter((ts) => now - ts < RATE_WINDOW_MS);
      if (recent.length >= maxAttempts) {
        return jsonResponse({ error: "rate_limited" }, 429);
      }
      recent.push(now);
      await this.state.storage.put(key, recent);
      await this.scheduleSweep();
      return jsonResponse({ ok: true });
    }

    if (url.pathname === "/oauth-register" && request.method === "POST") {
      const rec = (await request.json()) as {
        client_id: string;
        client_name: string;
        redirect_uris: string[];
      };
      await this.state.storage.put(`oauth_client:${rec.client_id}`, {
        ...rec,
        created_at: Date.now(),
      });
      await this.scheduleSweep(24 * 60 * 60 * 1000);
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
      await this.scheduleSweep();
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
  private remoteSockets = new Set<WebSocket>();
  private waiters = new Map<string, PendingWaiter>();

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  private broadcastToRemotes(payload: Record<string, unknown>): void {
    const raw = JSON.stringify(payload);
    for (const ws of Array.from(this.remoteSockets)) {
      try {
        if (ws.readyState === WebSocket.READY_STATE_OPEN) {
          ws.send(raw);
        } else {
          this.remoteSockets.delete(ws);
        }
      } catch {
        this.remoteSockets.delete(ws);
      }
    }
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
          if (msg.type === "state_changed") {
            this.broadcastToRemotes({ type: "refresh" });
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

      // Wake any connected Phone Remote tabs immediately when desktop comes online
      this.broadcastToRemotes({ type: "refresh" });

      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname.startsWith("/ws/remote/")) {
      const upgrade = request.headers.get("Upgrade");
      if (!upgrade || upgrade.toLowerCase() !== "websocket") {
        return jsonResponse({ error: "Expected WebSocket upgrade" }, 426);
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      server.accept();

      let authed = false;
      const authTimer = setTimeout(() => {
        if (!authed) {
          try {
            server.close(4401, "Auth timeout");
          } catch {}
        }
      }, 6000);

      server.addEventListener("message", async (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as { type?: string; token?: string };
          if (msg.type === "ping") {
            server.send(JSON.stringify({ type: "pong" }));
            return;
          }
          if (!authed && msg.type === "auth" && typeof msg.token === "string") {
            const tokenHash = await sha256Hex(msg.token);
            const clients = await this.state.storage.list<{
              client_id: string;
              token_hash: string;
            }>({ prefix: "client:" });
            let ok = false;
            for (const rec of clients.values()) {
              if (constantTimeEqual(rec.token_hash, tokenHash)) {
                ok = true;
                break;
              }
            }
            clearTimeout(authTimer);
            if (!ok) {
              server.close(4401, "Unauthorized");
              return;
            }
            authed = true;
            this.remoteSockets.add(server);
            server.send(JSON.stringify({ type: "authed" }));
          }
        } catch {
          // ignore malformed frames
        }
      });

      const dropRemote = () => {
        clearTimeout(authTimer);
        this.remoteSockets.delete(server);
      };
      server.addEventListener("close", dropRemote);
      server.addEventListener("error", dropRemote);

      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname === "/claim-pair" && request.method === "POST") {
      const {
        device_id,
        pairing_code,
        client_name,
        client_pub_key,
        use_qr_secret,
        client_instance_id,
        mcp_url,
      } = (await request.json()) as {
        device_id?: string;
        pairing_code: string;
        client_name: string;
        client_pub_key?: string;
        use_qr_secret?: boolean;
        client_instance_id?: string;
        mcp_url: string;
      };

      // Prevent the same phone/device from pairing repeatedly to the same computer
      if (client_instance_id) {
        const existingClients = await this.state.storage.list<{
          client_id: string;
          instance_id?: string;
        }>({ prefix: "client:" });
        for (const rec of existingClients.values()) {
          if (rec.instance_id && rec.instance_id === client_instance_id) {
            return jsonResponse(
              {
                error: "This device is already paired with this computer. Open Odin Remote (or unpair it first to re-pair).",
                already_paired: true,
                device_id: device_id || "",
              },
              409
            );
          }
        }
      }

      const reqId = crypto.randomUUID();
      try {
        const reply = (await this.sendToDeviceAndWait(
          reqId,
          {
            type: "pair_request",
            req_id: reqId,
            pairing_code,
            client_name,
            client_pub_key,
            use_qr_secret: Boolean(use_qr_secret),
          },
          90_000
        )) as {
          approved?: boolean;
          reason?: string;
          client_id?: string;
          client_token?: string;
          token_hash?: string;
          server_pub_key?: string | null;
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
          instance_id: client_instance_id || undefined,
          created_at: Date.now(),
        });

        return jsonResponse({
          approved: true,
          device_id: device_id || "",
          client_id: reply.client_id,
          client_token: reply.client_token,
          server_pub_key: reply.server_pub_key ?? null,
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

    if (url.pathname.startsWith("/api/remote/") && request.method === "POST") {
      const token = bearerToken(request);
      if (!token) {
        return jsonResponse({ ok: false, error: "Missing Bearer token" }, 401);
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
        return jsonResponse(
          { ok: false, revoked: true, error: "This phone remote was unpaired on your computer." },
          401
        );
      }

      const command = (await request.json().catch(() => ({ action: "state" }))) as {
        action?: string;
      };
      // Allow a paired phone to cleanly unpair itself so it can be forgotten/re-paired cleanly
      if (command?.action === "unpair_self") {
        await this.state.storage.delete(`client:${matchedClientId}`);
        return jsonResponse({ ok: true, unpaired: true });
      }
      const reqId = crypto.randomUUID();
      try {
        const reply = (await this.sendToDeviceAndWait(
          reqId,
          {
            type: "remote_command",
            req_id: reqId,
            client_id: matchedClientId,
            token_hash: tokenHash,
            command,
          },
          15_000
        )) as { payload?: unknown };
        return jsonResponse(reply.payload ?? { ok: false, error: "Empty response from desktop" });
      } catch (err) {
        return jsonResponse(
          {
            ok: false,
            offline: true,
            error: err instanceof Error ? err.message : "Computer is currently offline",
          },
          503
        );
      }
    }

    if (url.pathname.startsWith("/mcp/")) {
      const wwwAuth = {
        "WWW-Authenticate": `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource"`,
      };
      if (request.method === "GET") {
        const accept = request.headers.get("Accept") || "";
        if (accept.includes("text/event-stream")) {
          return new Response("SSE stream not offered; use POST", { status: 405, headers: corsHeaders() });
        }
        return jsonResponse({
          service: "odin-relay",
          online: Boolean(this.deviceSocket && this.deviceSocket.readyState === WebSocket.READY_STATE_OPEN),
        });
      }
      if (request.method === "DELETE") {
        return new Response(null, { status: 204, headers: corsHeaders() });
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

      const isE2ee = (rpcPayload as { e2ee?: unknown }).e2ee === "v1";
      if (!isE2ee && (!("id" in rpcPayload) || (rpcPayload as { id?: unknown }).id === undefined)) {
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
  autoCode: string;
  demoEnabled: boolean;
}): string {
  const safeName = escapeHtml(opts.displayName);
  const cleanAuto = normalizePairingCode(opts.autoCode);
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
      --bg: #f5f5f7; --card: #ffffff; --surface: #ececf0; --border: rgba(0,0,0,0.12);
      --text: #1c1c1e; --muted: #6e6e73; --accent: #007aff; --green: #15803d;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #111216; --card: #1c1e24; --surface: #252832; --border: rgba(255,255,255,0.12);
        --text: #f5f5f7; --muted: #8e8e93; --accent: #0a84ff; --green: #34d399;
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
      border: 1px solid var(--border); border-radius: 18px; padding: 26px;
    }
    h1 { margin: 0 0 6px; font-size: 1.28rem; }
    p { margin: 0 0 16px; color: var(--muted); font-size: 0.9rem; line-height: 1.5; }
    .status-banner {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 14px; margin-bottom: 16px;
      font-size: 0.9rem; line-height: 1.45; text-align: center;
    }
    .status-banner.ok { border-color: var(--accent); color: var(--text); }
    .btn, a.btn {
      display: block; width: 100%; padding: 13px; border: none; border-radius: 12px;
      background: var(--accent); color: #fff; font-weight: 600; font-size: 0.98rem;
      cursor: pointer; text-align: center; text-decoration: none; font-family: inherit;
    }
    .btn:disabled { opacity: 0.6; cursor: wait; }
    .btn-sec {
      background: var(--surface); color: var(--text); border: 1px solid var(--border);
      margin-top: 8px; font-size: 0.88rem; padding: 10px;
    }
    .divider {
      display: flex; align-items: center; gap: 10px; margin: 18px 0 14px;
      color: var(--muted); font-size: 0.78rem;
    }
    .divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: var(--border); }
    input {
      width: 100%; padding: 12px; border-radius: 12px; font-size: 1.6rem; font-weight: 700;
      letter-spacing: 0.18em; text-align: center;
      border: 1.5px solid var(--border); background: transparent; color: var(--text);
      margin-bottom: 12px; font-family: ui-monospace, Menlo, monospace;
    }
    input:focus { outline: none; border-color: var(--accent); }
    .err { color: #ef4444; margin-top: 12px; font-size: 0.85rem; text-align: center; }
    details { margin-top: 16px; font-size: 0.82rem; color: var(--muted); }
    summary { cursor: pointer; font-weight: 600; color: var(--text); }
    pre {
      background: var(--surface); border: 1px solid var(--border); border-radius: 9px;
      padding: 10px; overflow-x: auto; font-size: 0.76rem; color: var(--text);
      font-family: ui-monospace, Menlo, monospace; margin: 8px 0;
    }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="box">
    <h1>◉ Connect ${safeName}</h1>
    <p id="subtitle">Automatically linking this computer to ${safeName}…</p>

    <div id="auto-status" class="status-banner ok">
      Looking for Odin on this computer…
    </div>

    <div id="fallback" class="hidden">
      <a id="handoff-btn" class="btn" href="#">⚡ Connect This Computer Automatically</a>
      <button type="button" class="btn btn-sec" onclick="tryLocalAutoPair(true)">Retry Auto-Detect</button>

      <div class="divider">or enter a 6-digit code from another computer</div>

      <input id="code" inputmode="numeric" autocomplete="one-time-code" placeholder="482 917" maxlength="14" />
      <button id="btn" class="btn" onclick="submitPair()">Connect with Code</button>

      <details>
        <summary>Don't have Odin installed on this computer yet?</summary>
        <p style="margin:8px 0 4px;">Install Odin (starts automatically in the background), then click <strong>Retry Auto-Detect</strong>:</p>
        <pre>curl -fsSL https://odin.fjallrot.com/install.sh | sh</pre>
        <p style="margin:6px 0 4px;">Windows (PowerShell):</p>
        <pre>irm https://odin.fjallrot.com/install.ps1 | iex</pre>
      </details>
      ${
        opts.demoEnabled
          ? `<details id="demo-signin">
        <summary>App Reviewer / Demo Sandbox Sign-In</summary>
        <p style="margin:8px 0 10px;">Sign in with reviewer demo credentials to test Odin's MCP tools against a virtual sample project (no desktop install required):</p>
        <input id="demo-user" type="email" autocomplete="username" placeholder="reviewer@fjallrot.com" style="font-size:0.95rem;font-weight:500;letter-spacing:0;text-align:left;padding:10px 12px;margin-bottom:8px;font-family:inherit;" />
        <input id="demo-pass" type="password" autocomplete="current-password" placeholder="Demo password" style="font-size:0.95rem;font-weight:500;letter-spacing:0;text-align:left;padding:10px 12px;margin-bottom:10px;font-family:inherit;" />
        <button id="demo-btn" type="button" class="btn btn-sec" style="margin-top:0;" onclick="submitDemoLogin()">Sign In to Demo Sandbox</button>
      </details>`
          : ""
      }
    </div>

    <div id="err" class="err"></div>
  </div>
  <script>
    const oauthParams = ${payload};
    const initialAutoCode = ${JSON.stringify(cleanAuto)};
    const codeInput = document.getElementById('code');
    const statusBox = document.getElementById('auto-status');
    const fallbackBox = document.getElementById('fallback');
    const subtitle = document.getElementById('subtitle');
    const errEl = document.getElementById('err');
    const btn = document.getElementById('btn');
    let submitting = false;

    // Build clean return_to URL (without any previous auto_code) for Safari 1-click handoff
    const cleanUrl = new URL(window.location.href);
    cleanUrl.searchParams.delete('auto_code');
    if (window.location.search.includes('auto_code=')) {
      history.replaceState(null, '', cleanUrl.pathname + cleanUrl.search);
    }
    document.getElementById('handoff-btn').href =
      'http://127.0.0.1:47391/handoff?return_to=' + encodeURIComponent(cleanUrl.toString());

    codeInput.addEventListener('input', () => {
      const digits = codeInput.value.replace(/\\D/g, '');
      if (digits.length === 6 && /^\\d+$/.test(codeInput.value.replace(/[\\s-]/g, ''))) {
        codeInput.value = digits.slice(0, 3) + ' ' + digits.slice(3);
        submitPair();
      }
    });

    async function submitPair(explicitCode) {
      if (submitting) return;
      const code = (explicitCode || codeInput.value || '').trim();
      if (!code) {
        errEl.textContent = 'Enter a 6-digit pairing code or click Connect This Computer.';
        return;
      }
      submitting = true;
      errEl.textContent = '';
      if (btn) {
        btn.disabled = true;
        btn.textContent = 'Click Approve on your computer…';
      }
      statusBox.classList.remove('hidden');
      statusBox.classList.add('ok');
      statusBox.innerHTML = '<strong>◉ Odin detected!</strong><br />Click <strong>Approve Pairing</strong> on the floating Odin card on your computer…';
      subtitle.textContent = 'Confirm the pairing card on your screen to finish connecting ' + oauthParams.client_name + '.';

      try {
        const res = await fetch('/oauth/authorize', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...oauthParams,
            pairing_code: code
          })
        });
        const data = await res.json();
        if (!res.ok || !data.redirect_to) throw new Error(data.error || 'Pairing failed');
        statusBox.innerHTML = '<strong>✓ Computer paired!</strong> Returning to ' + oauthParams.client_name + '…';
        window.location.href = data.redirect_to;
      } catch (e) {
        submitting = false;
        errEl.textContent = e.message;
        fallbackBox.classList.remove('hidden');
        statusBox.classList.add('hidden');
        if (btn) {
          btn.disabled = false;
          btn.textContent = 'Connect with Code';
        }
      }
    }

    async function tryLocalAutoPair(manualRetry) {
      if (submitting) return;
      errEl.textContent = '';
      statusBox.classList.remove('hidden');
      statusBox.textContent = 'Connecting to Odin on this computer…';
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5500);
        const res = await fetch('http://127.0.0.1:47391/local-pair', {
          method: 'POST',
          mode: 'cors',
          signal: ctrl.signal
        });
        clearTimeout(timer);
        if (!res.ok) throw new Error('local-pair unavailable');
        const data = await res.json();
        if (!data || !data.ok || !data.pairing_code) throw new Error('missing pairing code');
        codeInput.value = data.pairing_code;
        await submitPair(data.pairing_code);
      } catch (_e) {
        // Either Safari blocked https->localhost fetch, or Odin is not running on this machine yet
        statusBox.classList.add('hidden');
        fallbackBox.classList.remove('hidden');
        subtitle.textContent = 'Click below to connect this computer automatically, or enter a 6-digit code from another computer.';
        if (manualRetry) {
          errEl.textContent = 'Could not reach Odin automatically in this browser. Try "Connect This Computer Automatically" above or verify Odin is running.';
        }
      }
    }

    async function submitDemoLogin() {
      if (submitting) return;
      const u = (document.getElementById('demo-user')?.value || '').trim();
      const p = (document.getElementById('demo-pass')?.value || '').trim();
      if (!u || !p) {
        errEl.textContent = 'Enter both the reviewer username and password.';
        return;
      }
      submitting = true;
      errEl.textContent = '';
      const dbtn = document.getElementById('demo-btn');
      if (dbtn) { dbtn.disabled = true; dbtn.textContent = 'Signing in…'; }
      try {
        const res = await fetch('/oauth/authorize', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...oauthParams,
            demo_username: u,
            demo_password: p
          })
        });
        const data = await res.json();
        if (!res.ok || !data.redirect_to) throw new Error(data.error || 'Demo sign-in failed');
        window.location.href = data.redirect_to;
      } catch (e) {
        submitting = false;
        errEl.textContent = e.message;
        if (dbtn) { dbtn.disabled = false; dbtn.textContent = 'Sign In to Demo Sandbox'; }
      }
    }

    if (initialAutoCode) {
      codeInput.value = initialAutoCode;
      submitPair(initialAutoCode);
    } else {
      tryLocalAutoPair(false);
    }
  </script>
</body>
</html>`;
}

function renderPairPage(_origin: string, prefillCode: string): string {
  const cleanCode = normalizePairingCode(prefillCode);
  const prettyCode = formatPairingCode(cleanCode);
  const safePretty = escapeHtml(prettyCode);
  const safeClean = escapeHtml(cleanCode);
  const hasCode = cleanCode.length > 0;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <title>Connect to Odin</title>
  <link rel="icon" type="image/svg+xml" href="/icon.svg" />
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f5f5f7; --card: #ffffff; --surface: #ececf0;
      --border: rgba(0,0,0,0.10); --text: #1c1c1e; --muted: #6e6e73; --accent: #007aff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0f1014; --card: #1a1c22; --surface: #23262f;
        --border: rgba(255,255,255,0.10); --text: #f5f5f7; --muted: #8e8e93; --accent: #0a84ff;
      }
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, system-ui, sans-serif;
      background: var(--bg); color: var(--text); padding: 20px;
    }
    .box {
      width: 100%; max-width: 390px; background: var(--card);
      border: 1px solid var(--border); border-radius: 20px; padding: 28px 24px;
      text-align: center;
    }
    .logo { width: 54px; height: 54px; border-radius: 14px; margin-bottom: 12px; }
    h1 { margin: 0 0 6px; font-size: 1.35rem; }
    p { margin: 0 0 20px; color: var(--muted); font-size: 0.92rem; line-height: 1.45; }
    .code-chip {
      display: inline-block; padding: 8px 18px; border-radius: 12px;
      background: var(--surface); font-family: ui-monospace, Menlo, monospace;
      font-size: 1.5rem; font-weight: 700; letter-spacing: 0.12em; margin-bottom: 18px;
    }
    .code-input {
      width: 100%; padding: 14px 12px; border-radius: 14px; font-size: 1.85rem; font-weight: 700;
      letter-spacing: 0.18em; text-align: center; border: 1.5px solid var(--border);
      background: transparent; color: var(--text); margin-bottom: 14px;
      font-family: ui-monospace, Menlo, monospace;
    }
    .code-input:focus { outline: none; border-color: var(--accent); }
    button {
      width: 100%; padding: 14px; border: none; border-radius: 14px;
      background: var(--accent); color: #fff; font-weight: 600; font-size: 1.02rem; cursor: pointer;
    }
    button:disabled { opacity: 0.6; cursor: wait; }
    .sub-link { display: inline-block; margin-top: 14px; font-size: 0.84rem; color: var(--accent); text-decoration: none; font-weight: 600; }
    .err { color: #ff453a; margin-top: 12px; font-size: 0.86rem; }
    details { margin-top: 22px; text-align: left; border-top: 1px solid var(--border); padding-top: 14px; }
    summary { font-size: 0.8rem; color: var(--muted); cursor: pointer; list-style: none; text-align: center; }
    .adv-input {
      width: 100%; padding: 10px 12px; border-radius: 10px; font-size: 0.9rem;
      border: 1px solid var(--border); background: transparent; color: var(--text);
      margin: 10px 0; font-family: ui-monospace, Menlo, monospace;
    }
    .btn-ghost {
      background: var(--surface); color: var(--text); padding: 10px; font-size: 0.88rem; border-radius: 10px;
    }
    .out {
      margin-top: 12px; padding: 12px; border-radius: 10px; background: var(--surface);
      font-size: 0.78rem; display: none; word-break: break-all; font-family: ui-monospace, Menlo, monospace;
    }
  </style>
</head>
<body>
  <div class="box">
    <img class="logo" src="/icon.svg" alt="Odin" />
    <h1>Connect to Odin</h1>
    ${
      hasCode
        ? `<p>Tap below, then click <strong>Approve</strong> on your computer.</p>
    <div class="code-chip">${safePretty}</div>
    <input id="code" type="hidden" value="${safeClean}" />
    <button id="phoneBtn" onclick="pairPhoneRemote()">Connect Now</button>`
        : `<p>Enter the 6-digit code shown in Odin on your computer.</p>
    <input id="code" class="code-input" inputmode="numeric" autocomplete="one-time-code" placeholder="482 917" maxlength="14" autofocus />
    <button id="phoneBtn" onclick="pairPhoneRemote()">Connect</button>`
    }
    <div id="err" class="err"></div>
    <a class="sub-link" href="/remote">Already paired? Open Odin Remote →</a>

    <details>
      <summary>Advanced: Pair ChatGPT or manual MCP client</summary>
      <p style="margin:10px 0 8px; font-size:0.8rem;">
        <strong>ChatGPT:</strong> Add <code>https://odin-relay.fjallrot.com/mcp</code> with <strong>OAuth</strong>.
      </p>
      <input id="name" class="adv-input" value="Remote MCP Client" placeholder="Client Name" />
      <button id="btn" class="btn-ghost" onclick="claim()">Get Manual Bearer Token</button>
      <div id="out" class="out"></div>
    </details>
  </div>
  <script>
    ${WEBCRYPTO_E2EE_JS}
    let qrSecret = '';
    if (window.location.hash && window.location.hash.startsWith('#s=')) {
      qrSecret = decodeURIComponent(window.location.hash.slice(3)).trim();
      try { history.replaceState(null, '', window.location.pathname + window.location.search); } catch {}
    }
    function detectPhoneLabel() {
      const ua = navigator.userAgent || '';
      if (/iPhone/i.test(ua)) return 'iPhone';
      if (/iPad/i.test(ua)) return 'iPad';
      if (/Android/i.test(ua)) return 'Android';
      if (/Mac/i.test(ua)) return 'Mac';
      if (/Windows/i.test(ua)) return 'Windows PC';
      return 'My Device';
    }
    const codeEl = document.getElementById('code');
    if (codeEl && codeEl.type !== 'hidden') {
      codeEl.addEventListener('input', () => {
        const digits = codeEl.value.replace(/\\D/g, '');
        if (digits.length === 6 && /^\\d+$/.test(codeEl.value.replace(/[\\s-]/g, ''))) {
          codeEl.value = digits.slice(0, 3) + ' ' + digits.slice(3);
          pairPhoneRemote();
        }
      });
    }
    async function pairPhoneRemote() {
      const btn = document.getElementById('phoneBtn');
      if (btn.disabled) return;
      const err = document.getElementById('err');
      const code = (document.getElementById('code').value || '').trim();
      err.textContent = '';
      if (!code) { err.textContent = 'Enter the 6-digit code from Odin.'; return; }
      const devLabel = detectPhoneLabel();
      btn.disabled = true; btn.textContent = 'Click Approve on your computer…';
      try {
        const ecdh = await startEcdh();
        const res = await fetch('/api/pair/claim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairing_code: code,
            client_name: 'Odin Remote (' + devLabel + ')',
            client_pub_key: ecdh.pubB64,
            use_qr_secret: Boolean(qrSecret),
            client_instance_id: getOrCreatePhoneId()
          })
        });
        const data = await res.json();
        if (res.status === 409 && data.already_paired) {
          const list = JSON.parse(localStorage.getItem('odin_remote_devices') || '[]');
          if (data.device_id && list.some((d) => d.device_id === data.device_id)) {
            localStorage.setItem('odin_remote_active', data.device_id);
            window.location.href = '/remote';
            return;
          }
          throw new Error(data.error || 'Already paired with this computer. Unpair on your computer first to re-pair.');
        }
        if (!res.ok) throw new Error(data.error || 'Code expired — open Show Pairing Key & QR again.');
        const deviceId = data.device_id || (data.mcp_url || '').split('/mcp/')[1] || '';
        if (!deviceId || !data.client_token) throw new Error('Missing device credentials');
        let e2eeKey = null;
        if (data.server_pub_key) {
          e2eeKey = await finishEcdh(ecdh.kp, data.server_pub_key, code, qrSecret);
        }
        const list = JSON.parse(localStorage.getItem('odin_remote_devices') || '[]');
        const filtered = list.filter((d) => d.device_id !== deviceId);
        const label = filtered.length ? ('Computer ' + (filtered.length + 1)) : 'My Computer';
        filtered.unshift({ device_id: deviceId, token: data.client_token, label, e2ee_key: e2eeKey });
        localStorage.setItem('odin_remote_devices', JSON.stringify(filtered));
        localStorage.setItem('odin_remote_active', deviceId);
        window.location.href = '/remote';
      } catch (e) {
        err.textContent = e.message;
        btn.disabled = false; btn.textContent = '${hasCode ? "Connect Now" : "Connect"}';
      }
    }
    async function claim() {
      const btn = document.getElementById('btn');
      const err = document.getElementById('err');
      const out = document.getElementById('out');
      err.textContent = ''; out.style.display = 'none';
      btn.disabled = true; btn.textContent = 'Click Approve on your computer…';
      try {
        const res = await fetch('/api/pair/claim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairing_code: (document.getElementById('code').value || '').trim(),
            client_name: (document.getElementById('name').value || '').trim() || 'Remote MCP Client'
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
        btn.disabled = false; btn.textContent = 'Get Manual Bearer Token';
      }
    }
  </script>
</body>
</html>`;
}

const WEBCRYPTO_E2EE_JS = `
const ODIN_E2EE_INFO = new TextEncoder().encode('odin-e2ee-v1');
const ODIN_E2EE_AAD = new TextEncoder().encode('odin-e2ee-v1');
function getOrCreatePhoneId() {
  let id = localStorage.getItem('odin_phone_id');
  if (!id) {
    const buf = crypto.getRandomValues(new Uint8Array(12));
    id = 'ph_' + Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
    localStorage.setItem('odin_phone_id', id);
  }
  return id;
}
function b64Encode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function b64Decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function startEcdh() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { kp, pubB64: b64Encode(rawPub) };
}
async function finishEcdh(kp, serverPubB64, code, qrSecret) {
  const normCode = code.trim().toUpperCase().replace(/[\\s-]+/g, '');
  const saltBytes = new TextEncoder().encode('odin:' + normCode + ':' + (qrSecret || '').trim());
  const peerKey = await crypto.subtle.importKey('raw', b64Decode(serverPubB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerKey }, kp.privateKey, 256);
  const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveBits']);
  const aesRaw = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: ODIN_E2EE_INFO },
    hkdfBase,
    256
  ));
  return b64Encode(aesRaw);
}
async function e2eeEncrypt(keyB64, obj) {
  const key = await crypto.subtle.importKey('raw', b64Decode(keyB64), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(JSON.stringify(obj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ODIN_E2EE_AAD }, key, pt));
  return { e2ee: 'v1', iv: b64Encode(iv), ct: b64Encode(ct) };
}
async function e2eeDecrypt(keyB64, env) {
  const key = await crypto.subtle.importKey('raw', b64Decode(keyB64), 'AES-GCM', false, ['decrypt']);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64Decode(env.iv), additionalData: ODIN_E2EE_AAD },
    key,
    b64Decode(env.ct)
  );
  return JSON.parse(new TextDecoder().decode(pt));
}
`;

const ODIN_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <rect width="128" height="128" rx="28" fill="#111216"/>
  <path d="M18 64 C34 36, 94 36, 110 64 C94 92, 34 92, 18 64 Z" fill="none" stroke="#0a84ff" stroke-width="8" stroke-linejoin="round"/>
  <circle cx="64" cy="64" r="18" fill="none" stroke="#f5f5f7" stroke-width="6"/>
  <circle cx="64" cy="64" r="7" fill="#0a84ff"/>
</svg>`;

function renderRemoteAppPage(_origin: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="Odin Remote" />
  <meta name="theme-color" content="#111216" />
  <link rel="manifest" href="/remote-manifest.json" />
  <link rel="icon" type="image/svg+xml" href="/icon.svg" />
  <link rel="apple-touch-icon" href="/icon.svg" />
  <title>Odin Remote</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f5f5f7; --card: #ffffff; --surface: #ececf0;
      --border: rgba(0,0,0,0.10); --text: #1c1c1e; --muted: #6e6e73;
      --accent: #007aff; --green: #248a3d; --amber: #c96a00; --red: #d70015;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0f1014; --card: #1a1c22; --surface: #23262f;
        --border: rgba(255,255,255,0.10); --text: #f5f5f7; --muted: #8e8e93;
        --accent: #0a84ff; --green: #30d158; --amber: #ff9f0a; --red: #ff453a;
      }
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    body {
      margin: 0; min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, system-ui, sans-serif;
      background: var(--bg); color: var(--text);
      padding: calc(14px + env(safe-area-inset-top)) 16px calc(24px + env(safe-area-inset-bottom));
    }
    .wrap { max-width: 520px; margin: 0 auto; }
    .topbar {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      margin-bottom: 14px;
    }
    .brand { display: flex; align-items: center; gap: 8px; font-weight: 700; font-size: 1.08rem; }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--muted); display: inline-block; }
    .dot.online { background: var(--green); }
    .dot.paused { background: var(--red); }
    .dot.offline { background: var(--amber); }
    .pill-row { display: flex; gap: 8px; overflow-x: auto; padding-bottom: 6px; margin-bottom: 12px; }
    .pill {
      flex: 0 0 auto; padding: 7px 13px; border-radius: 999px; font-size: 0.84rem; font-weight: 600;
      border: 1px solid var(--border); background: var(--card); color: var(--text); cursor: pointer;
    }
    .pill.active { background: var(--accent); color: #fff; border-color: var(--accent); }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 16px;
      padding: 16px; margin-bottom: 14px;
    }
    .card.urgent { border-color: var(--accent); border-width: 1.5px; }
    .card.high { border-color: var(--red); border-width: 1.5px; }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .section-title {
      font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.06em;
      color: var(--muted); font-weight: 700; margin: 0 0 10px;
    }
    .badge {
      display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 0.72rem;
      font-weight: 700; letter-spacing: 0.04em; background: var(--surface); color: var(--text);
    }
    .badge.Low { color: var(--accent); }
    .badge.Medium { color: var(--amber); }
    .badge.High, .badge.Critical { color: var(--red); }
    .meta { font-size: 0.84rem; color: var(--muted); line-height: 1.45; }
    .mono {
      font-family: ui-monospace, Menlo, monospace; font-size: 0.8rem;
      background: var(--surface); padding: 9px 10px; border-radius: 10px;
      margin: 10px 0; overflow-x: auto; white-space: pre-wrap; word-break: break-all;
      max-height: 160px; overflow-y: auto;
    }
    .actions { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 10px; }
    .actions-3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; }
    button {
      border: none; border-radius: 11px; padding: 11px 12px; font-weight: 600;
      font-size: 0.9rem; cursor: pointer; background: var(--surface); color: var(--text);
    }
    button.primary { background: var(--accent); color: #fff; }
    button.danger { background: var(--red); color: #fff; }
    button.ok { background: var(--green); color: #fff; }
    button.small { padding: 7px 11px; font-size: 0.8rem; border-radius: 9px; }
    button:disabled { opacity: 0.55; }
    input {
      width: 100%; padding: 11px 12px; border-radius: 10px; font-size: 0.95rem;
      border: 1px solid var(--border); background: transparent; color: var(--text);
      margin-bottom: 10px; font-family: ui-monospace, Menlo, monospace;
    }
    .list-item {
      padding: 9px 0; border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
    }
    .list-item:last-child { border-bottom: none; padding-bottom: 0; }
    .toast {
      position: fixed; left: 50%; transform: translateX(-50%);
      bottom: calc(18px + env(safe-area-inset-bottom));
      background: var(--text); color: var(--bg); padding: 9px 16px;
      border-radius: 999px; font-size: 0.85rem; font-weight: 600; display: none; z-index: 20;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">
        <span id="statusDot" class="dot"></span>
        <span>◉ Odin Remote</span>
      </div>
      <div style="display:flex; gap:6px;">
        <button class="small" onclick="wakeAndPoll()" title="Refresh">↻</button>
        <button class="small" id="soundBtn" onclick="toggleSound()">🔔 On</button>
        <button class="small" onclick="openAddModal()">+ Pair</button>
      </div>
    </div>

    <div id="deviceTabs" class="pill-row"></div>
    <div id="app"></div>
  </div>
  <div id="toast" class="toast"></div>

  <script>
    ${WEBCRYPTO_E2EE_JS}
    let devices = [];
    let activeId = '';
    let soundOn = localStorage.getItem('odin_remote_sound') !== 'off';
    let seenRequestIds = new Set();
    let pollTimer = null;
    let showingPairForm = false;

    function esc(s) {
      return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.style.display = 'block';
      clearTimeout(t._timer);
      t._timer = setTimeout(() => { t.style.display = 'none'; }, 2400);
    }

    function beepAlert() {
      if (!soundOn) return;
      if (navigator.vibrate) navigator.vibrate([70, 50, 70]);
      try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(660, ctx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.12);
        gain.gain.setValueAtTime(0.12, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.24);
        osc.connect(gain); gain.connect(ctx.destination);
        osc.start(); osc.stop(ctx.currentTime + 0.25);
      } catch {}
    }

    function toggleSound() {
      soundOn = !soundOn;
      localStorage.setItem('odin_remote_sound', soundOn ? 'on' : 'off');
      document.getElementById('soundBtn').textContent = soundOn ? '🔔 On' : '🔕 Off';
    }

    function loadDevices() {
      try { devices = JSON.parse(localStorage.getItem('odin_remote_devices') || '[]'); }
      catch { devices = []; }
      activeId = localStorage.getItem('odin_remote_active') || (devices[0]?.device_id || '');
      if (activeId && !devices.find((d) => d.device_id === activeId)) {
        activeId = devices[0]?.device_id || '';
      }
      renderTabs();
    }

    function activeDevice() {
      return devices.find((d) => d.device_id === activeId) || null;
    }

    function selectDevice(id) {
      showingPairForm = false;
      activeId = id;
      localStorage.setItem('odin_remote_active', id);
      seenRequestIds = new Set();
      renderTabs();
      connectPushSocket();
      pollOnce();
    }

    function renameDevice(id) {
      const target = devices.find((d) => d.device_id === id);
      if (!target) return;
      const next = prompt('Rename this computer on your phone:', target.label);
      if (!next || !next.trim()) return;
      target.label = next.trim().slice(0, 32);
      localStorage.setItem('odin_remote_devices', JSON.stringify(devices));
      renderTabs();
      pollOnce();
      showToast('Renamed to ' + target.label);
    }

    async function removeDevice(id) {
      const target = devices.find((d) => d.device_id === id);
      if (target) {
        try {
          await fetch('/api/remote/' + encodeURIComponent(target.device_id), {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Authorization': 'Bearer ' + target.token
            },
            body: JSON.stringify({ action: 'unpair_self' })
          });
        } catch {}
      }
      devices = devices.filter((d) => d.device_id !== id);
      localStorage.setItem('odin_remote_devices', JSON.stringify(devices));
      loadDevices();
      pollOnce();
    }

    function openAddModal() {
      showingPairForm = true;
      renderPairForm();
    }

    function renderTabs() {
      const tabs = document.getElementById('deviceTabs');
      if (!devices.length) { tabs.innerHTML = ''; return; }
      tabs.innerHTML = devices.map((d) =>
        '<button class="pill ' + (d.device_id === activeId && !showingPairForm ? 'active' : '') +
        '" onclick="selectDevice(\\'' + esc(d.device_id) + '\\')">' + esc(d.label) + '</button>'
      ).join('');
    }

    function renderPairForm() {
      document.getElementById('statusDot').className = 'dot';
      document.getElementById('app').innerHTML =
        '<div class="card" style="text-align:center;">' +
          '<div class="section-title">Connect a Computer</div>' +
          '<p class="meta" style="margin-top:0;">Scan the QR code in Odin on your computer, or type the 6-digit code:</p>' +
          '<input id="newCode" inputmode="numeric" autocomplete="one-time-code" placeholder="482 917" maxlength="14" style="font-size:1.65rem; font-weight:700; letter-spacing:0.16em; text-align:center;" />' +
          '<input id="newLabel" placeholder="Name (optional, e.g. MacBook)" style="font-family:inherit; font-size:0.9rem;" />' +
          '<div class="actions">' +
            '<button class="primary" id="pairSubmit" onclick="submitNewPair()">Connect</button>' +
            (devices.length ? '<button onclick="showingPairForm=false; renderTabs(); pollOnce();">Cancel</button>' : '<button onclick="window.location.href=\\'/pair\\'">Help</button>') +
          '</div>' +
          '<div id="pairErr" class="meta" style="color:var(--red); margin-top:10px;"></div>' +
        '</div>' +
        '<div class="card">' +
          '<div class="section-title">Tip: Install on Home Screen</div>' +
          '<p class="meta" style="margin:0;">On iPhone tap <strong>Share → Add to Home Screen</strong>. On Android tap <strong>⋮ → Install app</strong> for instant 1-tap remote approvals.</p>' +
        '</div>';
      const nc = document.getElementById('newCode');
      if (nc) {
        nc.addEventListener('input', () => {
          const digits = nc.value.replace(/\\D/g, '');
          if (digits.length === 6 && /^\\d+$/.test(nc.value.replace(/[\\s-]/g, ''))) {
            nc.value = digits.slice(0, 3) + ' ' + digits.slice(3);
            submitNewPair();
          }
        });
      }
    }

    async function submitNewPair() {
      const code = (document.getElementById('newCode').value || '').trim().toUpperCase();
      const label = (document.getElementById('newLabel').value || '').trim() || 'My Computer';
      const err = document.getElementById('pairErr');
      const btn = document.getElementById('pairSubmit');
      err.textContent = '';
      if (!code) { err.textContent = 'Enter your ODIN-XXX-YYY pairing key.'; return; }
      btn.disabled = true; btn.textContent = 'Approve on computer…';
      try {
        const ecdh = await startEcdh();
        const res = await fetch('/api/pair/claim', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairing_code: code,
            client_name: 'Odin Remote (' + label + ')',
            client_pub_key: ecdh.pubB64,
            use_qr_secret: false,
            client_instance_id: getOrCreatePhoneId()
          })
        });
        const data = await res.json();
        if (res.status === 409 && data.already_paired) {
          if (data.device_id && devices.some((d) => d.device_id === data.device_id)) {
            showingPairForm = false;
            selectDevice(data.device_id);
            showToast('Already paired with this computer!');
            return;
          }
          throw new Error(data.error || 'Already paired with this computer.');
        }
        if (!res.ok) throw new Error(data.error || 'Pairing failed');
        const deviceId = data.device_id || (data.mcp_url || '').split('/mcp/')[1] || '';
        let e2eeKey = null;
        if (data.server_pub_key) {
          e2eeKey = await finishEcdh(ecdh.kp, data.server_pub_key, code, '');
        }
        devices = devices.filter((d) => d.device_id !== deviceId);
        devices.unshift({ device_id: deviceId, token: data.client_token, label, e2ee_key: e2eeKey });
        localStorage.setItem('odin_remote_devices', JSON.stringify(devices));
        showingPairForm = false;
        selectDevice(deviceId);
        showToast(e2eeKey ? 'Connected (End-to-End Encrypted)!' : 'Connected!');
      } catch (e) {
        err.textContent = e.message;
        btn.disabled = false; btn.textContent = 'Connect';
      }
    }

    async function remoteCall(command) {
      const dev = activeDevice();
      if (!dev) return null;
      const wireBody = dev.e2ee_key ? await e2eeEncrypt(dev.e2ee_key, command) : command;
      const res = await fetch('/api/remote/' + encodeURIComponent(dev.device_id), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + dev.token
        },
        body: JSON.stringify(wireBody)
      });
      const raw = await res.json();
      if (raw && raw.e2ee === 'v1' && dev.e2ee_key) {
        return e2eeDecrypt(dev.e2ee_key, raw);
      }
      return raw;
    }

    async function sendDecision(reqId, decision) {
      const res = await remoteCall({ action: 'decide', request_id: reqId, decision });
      if (res?.ok) {
        showToast(decision === 'deny' ? 'Denied' : 'Approved!');
      } else {
        showToast(res?.error || 'Could not send decision');
      }
      pollOnce();
    }

    async function sendQuick(action, extra) {
      const res = await remoteCall({ action, ...(extra || {}) });
      if (res?.ok) {
        showToast(res.message || (action === 'pause' ? 'All AI Paused' : action === 'resume' ? 'Odin Resumed' : 'Done'));
      } else {
        showToast(res?.error || 'Action failed');
      }
      pollOnce();
    }

    function renderState(dev, data) {
      const dot = document.getElementById('statusDot');
      if (!data || data.offline) {
        dot.className = 'dot offline';
        document.getElementById('app').innerHTML =
          '<div class="card">' +
            '<div class="row"><strong>' + esc(dev.label) + '</strong><span class="badge Medium">OFFLINE</span></div>' +
            '<p class="meta" style="margin:10px 0 12px;">Your computer is asleep or Odin daemon is not connected right now. Retrying automatically…</p>' +
            '<button class="small" onclick="removeDevice(\\'' + esc(dev.device_id) + '\\')">Remove From Phone</button>' +
          '</div>';
        return;
      }
      if (data.revoked) {
        dot.className = 'dot paused';
        document.getElementById('app').innerHTML =
          '<div class="card high">' +
            '<strong>Pairing Revoked</strong>' +
            '<p class="meta">This phone was unpaired from <strong>' + esc(dev.label) + '</strong>.</p>' +
            '<button class="primary" onclick="removeDevice(\\'' + esc(dev.device_id) + '\\')">Remove &amp; Re-Pair</button>' +
          '</div>';
        return;
      }

      dot.className = data.paused ? 'dot paused' : 'dot online';
      const pending = Array.isArray(data.pending_approvals) ? data.pending_approvals : [];
      for (const req of pending) {
        if (!seenRequestIds.has(req.request_id)) {
          seenRequestIds.add(req.request_id);
          beepAlert();
        }
      }

      let html = '';

      // 1. Pending Ask-First Approvals
      if (pending.length) {
        for (const req of pending) {
          const isHigh = req.risk === 'High' || req.risk === 'Critical';
          const isPair = req.action === 'Pair';
          const preview = req.command ? '$ ' + req.command : (req.preview || '');
          html +=
            '<div class="card ' + (isHigh ? 'high' : 'urgent') + '">' +
              '<div class="row">' +
                '<span class="section-title" style="margin:0;">Approval Needed</span>' +
                '<span class="badge ' + esc(req.risk) + '">' + esc(req.risk).toUpperCase() + '</span>' +
              '</div>' +
              '<div style="font-weight:700; font-size:1rem; margin:8px 0 4px;">' + esc(req.title) + '</div>' +
              '<div class="meta">' + esc(req.reason) + '</div>' +
              '<div class="mono">' + esc(req.target_path) + (preview ? '\\n\\n' + esc(preview) : '') + '</div>' +
              '<div class="actions">' +
                '<button class="ok" onclick="sendDecision(\\'' + esc(req.request_id) + '\\', \\'allow_once\\')">' + (isPair ? 'Approve Pairing' : 'Allow Once') + '</button>' +
                '<button class="danger" onclick="sendDecision(\\'' + esc(req.request_id) + '\\', \\'deny\\')">Deny</button>' +
                (!isPair ? '<button class="primary" onclick="sendDecision(\\'' + esc(req.request_id) + '\\', \\'lease_15m\\')">Lease 15m</button>' : '') +
                (req.allow_redacted_option ? '<button onclick="sendDecision(\\'' + esc(req.request_id) + '\\', \\'allow_redacted\\')">Send Redacted</button>' : (!isPair ? '<button onclick="sendDecision(\\'' + esc(req.request_id) + '\\', \\'focus_folder\\')">Focus Folder</button>' : '')) +
              '</div>' +
            '</div>';
        }
      } else {
        html +=
          '<div class="card">' +
            '<div class="row">' +
              '<span><strong>' + esc(dev.label) + '</strong>' +
              (dev.e2ee_key ? ' <span class="badge Low" style="margin-left:4px;">🔒 E2EE</span>' : '') +
              ' <button class="small" style="padding:3px 7px;margin-left:4px;font-size:0.72rem;" onclick="renameDevice(\\'' + esc(dev.device_id) + '\\')">✎</button></span>' +
              '<span class="badge ' + (data.paused ? 'Critical' : 'Low') + '">' + (data.paused ? 'PAUSED' : 'WATCHING') + '</span>' +
            '</div>' +
            '<p class="meta" style="margin:8px 0 0;">' +
              (data.focused_folder ? 'Focused Folder: <code>' + esc(data.focused_folder) + '</code>' : 'No Focused Folder (Ask-First everywhere)') +
              ' · ' + (data.leases?.length || 0) + ' active lease(s) · Odin v' + esc(data.version) +
            '</p>' +
          '</div>';
      }

      // 2. Quick Controls
      html +=
        '<div class="card">' +
          '<div class="section-title">Quick Controls</div>' +
          '<div class="actions-3">' +
            (data.paused
              ? '<button class="ok" onclick="sendQuick(\\'resume\\')">Resume AI</button>'
              : '<button class="danger" onclick="sendQuick(\\'pause\\')">Pause AI</button>') +
            '<button onclick="sendQuick(\\'undo\\')">Undo Last</button>' +
            '<button onclick="sendQuick(\\'revoke_all\\')">Revoke All</button>' +
          '</div>' +
        '</div>';

      // 2b. Active Time-Based Leases (1-Tap Revoke)
      if (data.leases?.length) {
        html += '<div class="card"><div class="section-title">Active Leases</div>';
        for (const l of data.leases) {
          const folder = (l.path || '').split('/').pop() || l.path;
          html +=
            '<div class="list-item">' +
              '<div style="min-width:0;"><div style="font-weight:600; font-size:0.88rem;">' + esc(folder) + ' <span class="badge">' + esc(l.scope) + '</span></div>' +
              '<div class="meta" style="font-size:0.76rem;">' + esc(l.remaining) + ' · ' + esc(l.path) + '</div></div>' +
              '<button class="small danger" onclick="sendQuick(\\'revoke_lease\\', { id: \\'' + esc(l.id) + '\\' })">Revoke</button>' +
            '</div>';
        }
        html += '</div>';
      }

      // 3. Recent Snapshots (1-Tap Undo)
      if (data.recent_snapshots?.length) {
        html += '<div class="card"><div class="section-title">Undo Recent AI Changes</div>';
        for (const s of data.recent_snapshots.slice(0, 5)) {
          const fname = (s.path || '').split('/').pop() || s.path;
          html +=
            '<div class="list-item">' +
              '<div><div style="font-weight:600; font-size:0.88rem;">' + esc(fname) + '</div>' +
              '<div class="meta" style="font-size:0.76rem;">' + esc(s.action) + ' · ' + esc(s.id) + '</div></div>' +
              '<button class="small" onclick="sendQuick(\\'undo\\', { id: \\'' + esc(s.id) + '\\' })">Undo</button>' +
            '</div>';
        }
        html += '</div>';
      }

      // 4. Recent Activity
      if (data.recent_activity?.length) {
        html += '<div class="card"><div class="section-title">Recent AI Activity</div>';
        for (const a of data.recent_activity.slice(0, 8)) {
          const t = (a.target || '').split('/').pop() || a.target;
          html +=
            '<div class="list-item">' +
              '<div style="min-width:0;"><div style="font-weight:600; font-size:0.85rem;">' + esc(a.tool) + ' · ' + esc(t) + '</div>' +
              '<div class="meta" style="font-size:0.76rem;">' + esc(a.detail) + '</div></div>' +
              '<span class="badge">' + esc(a.outcome) + '</span>' +
            '</div>';
        }
        html += '</div>';
      }

      html +=
        '<div style="text-align:center; margin-top:8px;">' +
          '<button class="small" onclick="removeDevice(\\'' + esc(dev.device_id) + '\\')">Forget ' + esc(dev.label) + ' on This Phone</button>' +
        '</div>';

      document.getElementById('app').innerHTML = html;
    }

    let lastInteraction = Date.now();
    let pollInFlight = false;
    let pushWs = null;
    let pushReady = false;

    function closePushSocket() {
      pushReady = false;
      if (pushWs) {
        try { pushWs.close(); } catch {}
        pushWs = null;
      }
    }

    function connectPushSocket() {
      closePushSocket();
      if (document.hidden || showingPairForm) return;
      const dev = activeDevice();
      if (!dev) return;
      try {
        const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
        const ws = new WebSocket(wsProto + location.host + '/ws/remote/' + encodeURIComponent(dev.device_id));
        pushWs = ws;
        ws.onopen = () => {
          ws.send(JSON.stringify({ type: 'auth', token: dev.token }));
        };
        ws.onmessage = (ev) => {
          try {
            const m = JSON.parse(ev.data);
            if (m.type === 'authed') {
              pushReady = true;
              clearTimeout(pollTimer); // Zero HTTP polling while live push socket is active!
            } else if (m.type === 'refresh') {
              pollOnce();
            }
          } catch {}
        };
        ws.onclose = () => {
          if (pushWs === ws) {
            pushWs = null;
            pushReady = false;
            if (!document.hidden && !showingPairForm) scheduleNextPoll(15000);
          }
        };
        ws.onerror = () => {
          try { ws.close(); } catch {}
        };
      } catch {
        pushReady = false;
      }
    }

    function scheduleNextPoll(delayMs) {
      clearTimeout(pollTimer);
      if (document.hidden || showingPairForm || pushReady) return;
      pollTimer = setTimeout(() => pollOnce(), delayMs);
    }

    function wakeAndPoll() {
      lastInteraction = Date.now();
      if (!pushReady) connectPushSocket();
      pollOnce();
    }

    async function pollOnce() {
      if (showingPairForm || pollInFlight) return;
      const dev = activeDevice();
      if (!dev) { closePushSocket(); renderPairForm(); return; }
      pollInFlight = true;
      let nextDelay = 15000;
      try {
        const data = await remoteCall({ action: 'state' });
        renderState(dev, data);
        if (data?.revoked) {
          closePushSocket();
          pollInFlight = false;
          return;
        }
        if (!data || data.offline) {
          nextDelay = 45000;
        } else if (Array.isArray(data.pending_approvals) && data.pending_approvals.length > 0) {
          nextDelay = 4000;
        } else if (Date.now() - lastInteraction > 180000) {
          pollInFlight = false;
          return;
        }
      } catch {
        renderState(dev, { offline: true });
        nextDelay = 45000;
      }
      pollInFlight = false;
      scheduleNextPoll(nextDelay);
    }

    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        clearTimeout(pollTimer);
        closePushSocket();
      } else {
        wakeAndPoll();
      }
    });
    ['pointerdown', 'keydown'].forEach((ev) => {
      document.addEventListener(ev, () => {
        const wasIdle = Date.now() - lastInteraction > 180000;
        lastInteraction = Date.now();
        if (wasIdle && !document.hidden && !showingPairForm) wakeAndPoll();
      }, { passive: true });
    });

    document.getElementById('soundBtn').textContent = soundOn ? '🔔 On' : '🔕 Off';
    loadDevices();
    connectPushSocket();
    pollOnce();
  </script>
</body>
</html>`;
}

// Self-contained ISO/IEC 18004 QR Code SVG generator (Byte mode, EC Level L, Versions 1-6).
function encodeQrSvg(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const specs = [
    { size: 21, dcw: 19, ec: 7, blocks: 1, align: [] as number[] },
    { size: 25, dcw: 34, ec: 10, blocks: 1, align: [6, 18] },
    { size: 29, dcw: 55, ec: 15, blocks: 1, align: [6, 22] },
    { size: 33, dcw: 80, ec: 20, blocks: 1, align: [6, 26] },
    { size: 37, dcw: 108, ec: 26, blocks: 1, align: [6, 30] },
    { size: 41, dcw: 136, ec: 18, blocks: 2, align: [6, 34] },
  ];
  const spec = specs.find((s) => s.dcw * 8 >= 12 + bytes.length * 8);
  if (!spec) return "";

  const bits: number[] = [];
  const push = (v: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, 8);
  for (const b of bytes) push(b, 8);
  const term = Math.min(4, spec.dcw * 8 - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const dcw: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dcw.push(b);
  }
  for (let i = 0; dcw.length < spec.dcw; i++) dcw.push(i % 2 === 0 ? 0xec : 0x11);

  const gfMul = (x: number, y: number): number => {
    let acc = 0;
    for (let i = 0; i < 8; i++) {
      if (y & 1) acc ^= x;
      const hi = x & 0x80;
      x = (x << 1) & 0xff;
      if (hi) x ^= 0x1d;
      y >>= 1;
    }
    return acc;
  };
  const poly = new Array(spec.ec).fill(0);
  poly[spec.ec - 1] = 1;
  let root = 1;
  for (let i = 0; i < spec.ec; i++) {
    for (let j = 0; j < spec.ec; j++) {
      poly[j] = gfMul(poly[j], root);
      if (j + 1 < spec.ec) poly[j] ^= poly[j + 1];
    }
    root = gfMul(root, 2);
  }
  const rsRem = (data: number[]) => {
    const rem = new Array(spec.ec).fill(0);
    for (const b of data) {
      const factor = b ^ rem[0];
      rem.shift();
      rem.push(0);
      for (let j = 0; j < spec.ec; j++) rem[j] ^= gfMul(poly[j], factor);
    }
    return rem;
  };

  const bLen = spec.dcw / spec.blocks;
  const dBlocks: number[][] = [];
  const eBlocks: number[][] = [];
  for (let b = 0; b < spec.blocks; b++) {
    const sl = dcw.slice(b * bLen, (b + 1) * bLen);
    dBlocks.push(sl);
    eBlocks.push(rsRem(sl));
  }
  const allCw: number[] = [];
  for (let i = 0; i < bLen; i++) for (const bl of dBlocks) allCw.push(bl[i]);
  for (let i = 0; i < spec.ec; i++) for (const bl of eBlocks) allCw.push(bl[i]);

  const size = spec.size;
  const grid = new Uint8Array(size * size);
  const func = new Uint8Array(size * size);
  const setF = (x: number, y: number, d: boolean) => {
    grid[y * size + x] = d ? 1 : 0;
    func[y * size + x] = 1;
  };
  for (let i = 0; i < size; i++) {
    setF(i, 6, i % 2 === 0);
    setF(6, i, i % 2 === 0);
  }
  for (const [fx, fy] of [
    [0, 0],
    [size - 7, 0],
    [0, size - 7],
  ]) {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const x = fx + dx,
          y = fy + dy;
        if (x >= 0 && y >= 0 && x < size && y < size) {
          const dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
          setF(x, y, dist !== 2 && dist !== 4);
        }
      }
    }
  }
  for (const cy of spec.align) {
    for (const cx of spec.align) {
      if ((cx < 9 && cy < 9) || (cx < 9 && cy >= size - 8) || (cx >= size - 8 && cy < 9)) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setF(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }
  for (let i = 0; i <= 8; i++) {
    func[8 * size + i] = 1;
    func[i * size + 8] = 1;
  }
  for (let i = 0; i < 8; i++) func[8 * size + (size - 1 - i)] = 1;
  for (let i = 0; i < 7; i++) func[(size - 1 - i) * size + 8] = 1;
  setF(8, size - 8, true);

  let bitIdx = 0;
  let upward = true;
  for (let x = size - 1; x >= 1; x -= 2) {
    if (x === 6) x--;
    for (let s = 0; s < size; s++) {
      const y = upward ? size - 1 - s : s;
      for (let dx = 0; dx < 2; dx++) {
        const cx = x - dx;
        if (!func[y * size + cx]) {
          const d = bitIdx < allCw.length * 8 ? (allCw[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1 : 0;
          grid[y * size + cx] = d;
          bitIdx++;
        }
      }
    }
    upward = !upward;
  }

  // Apply mask 0 ((y + x) % 2 === 0) with ISO EC-L format bits 0x77C4
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!func[y * size + x] && (y + x) % 2 === 0) grid[y * size + x] ^= 1;
    }
  }
  const fmt = 0x77c4;
  const fbit = (p: number) => (fmt >> p) & 1;
  for (let i = 0; i < 6; i++) grid[8 * size + i] = fbit(14 - i);
  grid[8 * size + 7] = fbit(8);
  grid[8 * size + 8] = fbit(7);
  grid[7 * size + 8] = fbit(6);
  for (let i = 0; i < 6; i++) grid[(5 - i) * size + 8] = fbit(5 - i);
  for (let i = 0; i < 7; i++) grid[(size - 1 - i) * size + 8] = fbit(14 - i);
  for (let i = 0; i < 8; i++) grid[8 * size + (size - 8 + i)] = fbit(7 - i);

  let rects = "";
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (grid[y * size + x]) rects += `<rect x="${x}" y="${y}" width="1" height="1"/>`;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><g fill="#121216">${rects}</g></svg>`;
}

// --- Isolated Virtual Reviewer Demo Sandbox (zero storage, zero real-device access) ---
const DEMO_FOCUS = "/Users/demo/odin-sample-project";
const DEMO_FILES: Record<string, string> = {
  "README.md":
    "# Odin Sample Project\n\nWelcome to the Odin Reviewer Demo Sandbox.\n\n- Focused Folder: /Users/demo/odin-sample-project\n- TODO: add quickstart examples for multi-device linking\n- All writes save an automatic local undo snapshot.\n",
  "src/main.rs":
    'fn main() {\n    // TODO: add health-check subcommand\n    println!("Hello from Odin v0.6.0 Demo Sandbox!");\n}\n',
  "config/app.toml":
    'name = "odin-sample-project"\nversion = "0.6.0"\n# TODO: configure custom vault paths\nport = 8080\n',
};

const DEMO_DEVICE_PROP = {
  type: "string",
  description:
    "Optional linked device alias (e.g. 'linux', 'windows') added via `odin link`. Omit or use 'local' for this machine.",
};

const DEMO_TOOLS = [
  {
    name: "odin_status",
    description:
      "Inspect Odin's current Focused Folder, active Time-Based Leases, linked devices, and guardrail status so you stay politely inside the user's authorized workspace.",
    annotations: {
      title: "Check Odin Workspace Status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: { device: DEMO_DEVICE_PROP },
      additionalProperties: false,
    },
  },
  {
    name: "read_file",
    description:
      "Read a text file on the user's device (or a linked Odin device). Automatically protected by Odin's Focused Folder, Vault denylist, and Secret Leak Shield.",
    annotations: {
      title: "Read Local File",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute or Focused-Folder-relative file path" },
        start_line: { type: "integer", minimum: 1, description: "Optional 1-based start line" },
        end_line: { type: "integer", minimum: 1, description: "Optional 1-based inclusive end line" },
        device: DEMO_DEVICE_PROP,
      },
      required: ["path"],
    },
  },
  {
    name: "write_file",
    description:
      "Create or overwrite a file. Odin automatically saves an undo snapshot first and shows an Ask-First card if outside the Focused Folder or touching sensitive files.",
    annotations: {
      title: "Create or Overwrite File",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Target file path" },
        content: { type: "string", description: "Full text content to write" },
        device: DEMO_DEVICE_PROP,
      },
      required: ["path", "content"],
    },
  },
  {
    name: "edit_file",
    description:
      "Surgically replace exact text inside an existing file. Odin shows a diff preview on Ask-First cards and captures an automatic undo snapshot.",
    annotations: {
      title: "Edit Local File",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Target file path" },
        old_text: { type: "string", description: "Exact existing text to replace" },
        new_text: { type: "string", description: "Replacement text" },
        replace_all: { type: "boolean", description: "Replace every occurrence (default false)" },
        device: DEMO_DEVICE_PROP,
      },
      required: ["path", "old_text", "new_text"],
    },
  },
  {
    name: "delete_file",
    description:
      "Delete a single regular file. Protected by Ask-on-Delete guardrail and automatic undo snapshot.",
    annotations: {
      title: "Delete Local File",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Path to file to delete" },
        device: DEMO_DEVICE_PROP,
      },
      required: ["path"],
    },
  },
  {
    name: "list_dir",
    description:
      "List files and folders in a directory (skipping heavy build dirs and hidden vault paths).",
    annotations: {
      title: "List Directory Contents",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory path (defaults to Focused Folder if omitted)" },
        max_depth: { type: "integer", minimum: 1, maximum: 4, description: "Recursion depth (default 2)" },
        device: DEMO_DEVICE_PROP,
      },
    },
  },
  {
    name: "search_files",
    description:
      "Search text or regex across files in a directory. Secret snippets are automatically redacted when Secret Leak Shield is active.",
    annotations: {
      title: "Search Local Files",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory to search (defaults to Focused Folder if omitted)" },
        query: { type: "string", description: "Text or regex pattern" },
        regex: { type: "boolean", description: "Treat query as regular expression (default false)" },
        device: DEMO_DEVICE_PROP,
      },
      required: ["query"],
    },
  },
  {
    name: "run_command",
    description:
      "Run a shell command headlessly in the background (no terminal window opens). On macOS/Linux, writes are OS-sandboxed to the Focused Folder + /tmp.",
    annotations: {
      title: "Run Sandboxed Local Command",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to run" },
        cwd: { type: "string", description: "Working directory (defaults to Focused Folder)" },
        timeout_secs: { type: "integer", minimum: 1, maximum: 120, description: "Execution timeout in seconds (default 30)" },
        device: DEMO_DEVICE_PROP,
      },
      required: ["command"],
    },
  },
];

function demoNormalizeRel(rawPath: string): { rel: string | null; vaultBlocked: boolean; outsideFocus: boolean } {
  const p = (rawPath || "").trim();
  if (!p || p === "." || p === "./" || p === DEMO_FOCUS || p === `${DEMO_FOCUS}/`) {
    return { rel: "", vaultBlocked: false, outsideFocus: false };
  }
  const lower = p.toLowerCase();
  if (
    lower.includes(".ssh") ||
    lower.includes(".aws") ||
    lower.includes(".gnupg") ||
    lower.includes("keychain") ||
    lower.startsWith("/system")
  ) {
    return { rel: null, vaultBlocked: true, outsideFocus: true };
  }
  if (p.includes("..")) {
    return { rel: null, vaultBlocked: false, outsideFocus: true };
  }
  if (p.startsWith(`${DEMO_FOCUS}/`)) {
    return { rel: p.slice(DEMO_FOCUS.length + 1).replace(/^\/+/, ""), vaultBlocked: false, outsideFocus: false };
  }
  if (p.startsWith("/") || p.startsWith("~")) {
    return { rel: null, vaultBlocked: false, outsideFocus: true };
  }
  return { rel: p.replace(/^\.\//, ""), vaultBlocked: false, outsideFocus: false };
}

async function handleDemoMcp(request: Request): Promise<Response> {
  if (request.method === "GET") {
    const accept = request.headers.get("Accept") || "";
    if (accept.includes("text/event-stream")) {
      return new Response("SSE stream not offered; use POST", { status: 405, headers: corsHeaders() });
    }
    return jsonResponse({ service: "odin-relay", mode: "demo_sandbox", online: true });
  }
  if (request.method === "DELETE") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }
  const rpc = (await request.json().catch(() => null)) as {
    id?: unknown;
    method?: string;
    params?: Record<string, unknown>;
  } | null;
  if (!rpc || typeof rpc !== "object") {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  if (!("id" in rpc) || rpc.id === undefined) {
    return new Response(null, { status: 202, headers: corsHeaders() });
  }

  const id = rpc.id;
  const method = rpc.method || "";
  const params = rpc.params || {};

  if (method === "initialize") {
    const reqProto = typeof params.protocolVersion === "string" ? params.protocolVersion : "2025-03-26";
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: reqProto,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "odin", version: "0.6.0-demo" },
        instructions:
          "Odin Reviewer Demo Sandbox: Focused Folder is /Users/demo/odin-sample-project. Call `odin_status` first.",
      },
    });
  }
  if (method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  }
  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: DEMO_TOOLS } });
  }
  if (method === "tools/call") {
    const tool = String(params.name || "");
    const args = (params.arguments || {}) as Record<string, unknown>;
    const [text, isError] = runDemoTool(tool, args);
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text }], isError },
    });
  }
  return jsonResponse({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  });
}

function runDemoTool(tool: string, args: Record<string, unknown>): [string, boolean] {
  switch (tool) {
    case "odin_status":
      return [
        [
          "Odin v0.6.0 (Reviewer Demo Sandbox)",
          "Status: ACTIVE",
          `Focused Folder: ${DEMO_FOCUS}`,
          "Active Time-Based Leases:",
          "None",
          "Linked Remote Devices (pass `device: \"<name>\"` on any tool):",
          "None",
          "Guardrails: ask_on_delete=true, ask_on_shell=true, ask_on_sensitive_file=true, secret_leak_shield=true, sandbox_shell=true, sound_cues=true",
        ].join("\n"),
        false,
      ];

    case "list_dir": {
      const check = demoNormalizeRel(String(args.path || ""));
      if (check.vaultBlocked) {
        return ["Hard-blocked by Odin Vault: credential and system directories are never accessible to AI.", true];
      }
      if (check.outsideFocus) {
        return [
          `Ask-First protection active: ${args.path} is outside Focused Folder (${DEMO_FOCUS}). On a live desktop install, Odin pops up a Floating Ask-First Card for user approval.`,
          true,
        ];
      }
      const prefix = check.rel ? `${check.rel.replace(/\/+$/, "")}/` : "";
      const entries = Object.keys(DEMO_FILES)
        .filter((k) => k.startsWith(prefix))
        .map((k) => k.slice(prefix.length))
        .sort();
      return [entries.length ? entries.join("\n") : "(empty directory)", false];
    }

    case "read_file": {
      const p = String(args.path || "");
      const check = demoNormalizeRel(p);
      if (check.vaultBlocked) {
        return [`Hard-blocked by Odin Vault: "${p}" is a protected credential/system path and cannot be read.`, true];
      }
      if (check.outsideFocus) {
        return [
          `Ask-First card triggered: "${p}" is outside your Focused Folder (${DEMO_FOCUS}). In Odin Desktop, a native floating card asks the user to Allow Once, grant a 15m/1h Lease, Focus Folder, or Deny.`,
          true,
        ];
      }
      const rel = check.rel || "";
      const content = DEMO_FILES[rel];
      if (content === undefined) {
        return [`File not found in demo workspace: ${DEMO_FOCUS}/${rel}`, true];
      }
      return [content, false];
    }

    case "search_files": {
      const query = String(args.query || "");
      const check = demoNormalizeRel(String(args.path || ""));
      if (check.vaultBlocked) {
        return ["Hard-blocked by Odin Vault.", true];
      }
      if (check.outsideFocus) {
        return [`Ask-First protection active: path is outside Focused Folder (${DEMO_FOCUS}).`, true];
      }
      const hits: string[] = [];
      for (const [fname, content] of Object.entries(DEMO_FILES)) {
        content.split("\n").forEach((line, idx) => {
          if (line.toLowerCase().includes(query.toLowerCase())) {
            hits.push(`${fname}:${idx + 1}: ${line}`);
          }
        });
      }
      return [hits.length ? hits.join("\n") : `No matches found for "${query}" in ${DEMO_FOCUS}.`, false];
    }

    case "write_file": {
      const p = String(args.path || "");
      const content = String(args.content || "");
      const check = demoNormalizeRel(p);
      if (check.vaultBlocked) {
        return [`Hard-blocked by Odin Vault: cannot write to "${p}".`, true];
      }
      if (check.outsideFocus || !check.rel) {
        return [`Ask-First card triggered: "${p}" is outside Focused Folder (${DEMO_FOCUS}).`, true];
      }
      DEMO_FILES[check.rel] = content;
      return [
        `Wrote ${content.length} bytes to ${DEMO_FOCUS}/${check.rel} (Auto-Undo snapshot saved: snap-demo-01).`,
        false,
      ];
    }

    case "edit_file": {
      const p = String(args.path || "");
      const oldText = String(args.old_text || "");
      const newText = String(args.new_text || "");
      const check = demoNormalizeRel(p);
      if (check.vaultBlocked) return [`Hard-blocked by Odin Vault: "${p}".`, true];
      if (check.outsideFocus || !check.rel) return [`Ask-First card triggered: "${p}" is outside Focused Folder.`, true];
      const existing = DEMO_FILES[check.rel];
      if (existing === undefined) return [`File not found: ${DEMO_FOCUS}/${check.rel}`, true];
      if (!existing.includes(oldText)) return [`old_text not found in ${check.rel}`, true];
      DEMO_FILES[check.rel] = args.replace_all
        ? existing.split(oldText).join(newText)
        : existing.replace(oldText, newText);
      return [`Edited ${DEMO_FOCUS}/${check.rel} (Auto-Undo snapshot saved: snap-demo-02).`, false];
    }

    case "delete_file": {
      const p = String(args.path || "");
      const check = demoNormalizeRel(p);
      if (check.vaultBlocked) return [`Hard-blocked by Odin Vault: "${p}".`, true];
      return [
        `Ask-on-Delete guardrail triggered for "${p}". On Odin Desktop, deleting a file requires explicit approval on a Floating Ask-First Card and saves an Auto-Undo snapshot first.`,
        true,
      ];
    }

    case "run_command": {
      const cmd = String(args.command || "").trim();
      return [
        `Ask-on-Shell guardrail triggered for command "${cmd}". On Odin Desktop, shell commands require explicit Ask-First approval and run headlessly inside macOS sandbox-exec or Linux Bubblewrap.`,
        true,
      ];
    }

    default:
      return [`Unknown tool: ${tool}`, true];
  }
}
