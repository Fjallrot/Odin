export interface Env {
  ODIN_ROOMS: DurableObjectNamespace;
  PAIR_CODES: DurableObjectNamespace;
}

const PAIR_TTL_MS = 120_000; // 2 minutes
const RPC_TIMEOUT_MS = 120_000; // Allow user time to read & click floating Ask-First card

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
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
    ...extra,
  };
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json" }),
  });
}

function bearerToken(req: Request): string | null {
  const auth = req.headers.get("Authorization") || "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return null;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/" || path === "/pair") {
      return new Response(PAIR_PAGE_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    if (path === "/healthz") {
      return jsonResponse({ ok: true, service: "odin-relay" });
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

      // Register device secret hash in its private Durable Object
      const roomStub = env.ODIN_ROOMS.get(env.ODIN_ROOMS.idFromName(body.device_id));
      const regRes = await roomStub.fetch("https://odin.internal/register-device", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_token_hash: body.device_token_hash }),
      });
      if (!regRes.ok) {
        return regRes;
      }

      // Store single-use code -> device_id in global pair index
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
        pair_url: `${url.origin}/pair`,
        mcp_url: `${url.origin}/mcp/${body.device_id}`,
      });
    }

    // 2. Remote client / browser claims a pairing code -> triggers floating card on user's Mac/PC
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
      const claimRes = await roomStub.fetch("https://odin.internal/claim-pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pairing_code: rawCode,
          client_name: clientName,
          mcp_url: `${url.origin}/mcp/${device_id}`,
        }),
      });
      return claimRes;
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

    // 5. Streamable HTTP MCP JSON-RPC endpoint for ChatGPT Web / remote MCP clients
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
 * Single-use short-lived pairing code index (2-minute TTL).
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

    // Register or verify device token hash on pair/init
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

    // Outbound WebSocket upgrade from local `odin daemon`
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

    // Claim pairing code -> forward pair_request to desktop floating card!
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

    // Revoke client(s) triggered by local `odin unpair`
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

    // MCP Streamable HTTP endpoint (`POST /mcp/<device_id>`)
    if (url.pathname.startsWith("/mcp/")) {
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
        return jsonResponse({ error: "Missing Authorization: Bearer <token>" }, 401);
      }
      const tokenHash = await sha256Hex(token);

      // Verify token against active paired clients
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
        return jsonResponse({ error: "Invalid or revoked Odin client token" }, 401);
      }

      const rpcPayload = await request.json().catch(() => null);
      if (!rpcPayload || typeof rpcPayload !== "object") {
        return jsonResponse(
          { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
          400
        );
      }

      // JSON-RPC notification (no id) -> accept immediately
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
    p { margin: 0 0 18px; color: var(--muted); font-size: 0.9rem; }
    label { display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 6px; }
    input {
      width: 100%; padding: 10px 12px; border-radius: 10px; font-size: 0.95rem;
      border: 1px solid var(--border); background: transparent; color: var(--text);
      margin-bottom: 14px; font-family: ui-monospace, Menlo, monospace;
    }
    button {
      width: 100%; padding: 11px; border: none; border-radius: 10px;
      background: var(--accent); color: #fff; font-weight: 600; font-size: 0.95rem;
      cursor: pointer;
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
    <p>Run <code>odin pair</code> on your computer, then enter the 2-minute code below and approve the floating card on your screen.</p>
    <label for="code">Pairing Code</label>
    <input id="code" placeholder="ODIN-482-K9P" autocomplete="off" />
    <label for="name">Client Name</label>
    <input id="name" value="ChatGPT Web" />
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
            client_name: document.getElementById('name').value.trim() || 'Remote AI Client'
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Pairing failed');
        out.style.display = 'block';
        out.innerHTML =
          '<strong>Paired! Paste into ChatGPT Developer Mode (Custom MCP Server):</strong><br><br>' +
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
