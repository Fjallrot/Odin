# Odin Cloudflare Workers Relay

Zero-port, outbound-only HTTPS MCP & device-pairing relay for **Odin**, designed to run on the **Cloudflare Workers Free Plan** (using SQLite-backed Durable Objects).

## How Security Works

1. Your local `odin daemon` opens an **outbound** TLS WebSocket (`wss://`) to its private `OdinDeviceRoom` Durable Object—you never open firewall or router ports.
2. `odin pair` creates a single-use **2-minute pairing code** (`ODIN-XXX-YYY`).
3. Claiming the code sends a `pair_request` to your desktop, which pops up an **Odin Floating Confirmation Card**. Nothing is paired until you explicitly click **Approve Pairing** on your own screen.
4. Every remote MCP call (`POST /mcp/<device_id>`) requires a per-device Bearer token (verified by SHA-256 hash on the relay **and** re-verified locally by `odin daemon`), and still passes through your local **Focused Folder**, **Time-Based Leases**, **Hard-Locked Vault**, **Secret Leak Shield**, and **Floating Ask-First Cards**.

## Deploy to Cloudflare (Free Tier)

```bash
cd relay
npm install
npx wrangler login
npx wrangler deploy
```

Then attach your custom domain (e.g. `relay.odin.fjallrot.com`) in Cloudflare Dashboard → **Workers & Pages → odin-relay → Settings → Domains & Routes**.

Finally, pair your Mac/PC:

```bash
odin pair --relay https://relay.odin.fjallrot.com
```
