# Publishing Odin to AI Platform Directories

All plugin manifests, `.mcpb` bundles, and `server.json` are already in place in `Fjallrot/Odin`. Use this checklist to list Odin across every major AI platform directory:

## 1. Official MCP Registry (VS Code, GitHub Copilot & MCP Clients)
Uses [`server.json`](server.json) with namespace `com.fjallrot/odin`:

```bash
# Install the official MCP Publisher CLI
brew install mcp-publisher

# Verify domain ownership (fjallrot.com via DNS TXT or GitHub) and publish:
cd /Users/home/code/rust/Plugins/odin
mcp-publisher login github
mcp-publisher publish
```
- Registry portal: https://registry.modelcontextprotocol.io

## 2. Claude Desktop Extensions (`.mcpb`)
- Automated GitHub Releases attach both:
  - `odin-darwin-arm64.mcpb` (macOS Apple Silicon)
  - `odin-windows-x86_64.mcpb` (Windows x64)
- Users can double-click either file to install directly into **Claude Desktop → Settings → Extensions**.

## 3. Claude Code (`/plugin`)
- Repository root already includes `.claude-plugin/plugin.json` and `.mcp.json`.
- Users can install directly from `Fjallrot/Odin` via Claude Code's `/plugin` workflow.

## 4. Cursor & Community MCP Directories
- **Cursor 1-Click Install:** Live button on https://odin.fjallrot.com (`cursor://anysphere.cursor-deeplink/mcp/install?...`).
- **Smithery:** https://smithery.ai (submit `https://github.com/Fjallrot/Odin`)
- **Glama:** https://glama.ai/mcp/servers (submit `https://github.com/Fjallrot/Odin`)
- **Awesome MCP Servers:** Open a PR adding Odin to `punkpeye/awesome-mcp-servers`.

## 5. ChatGPT Web / Connectors
- **Today (Developer Mode):** Users run `odin pair`, approve on their desktop floating card at `https://odin-relay.fjallrot.com/pair`, and paste their private `/mcp/<device_id>` URL + Bearer token into **ChatGPT → Settings → Apps / Connectors → Add custom MCP server**.
- **Public ChatGPT Connectors Store (Future v0.3):** Add OAuth 2.0 PKCE endpoints to `relay/` and submit via https://platform.openai.com.
