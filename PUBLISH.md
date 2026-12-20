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
- **Smithery / Arcade:** Public directory indexes directly from the Official MCP Registry (`io.github.Fjallrot/odin`).
- **Glama:** https://glama.ai/mcp/servers (submit `https://github.com/Fjallrot/Odin`)
- **Awesome MCP Servers:** Open a PR adding Odin to `punkpeye/awesome-mcp-servers`.

## 5. ChatGPT Public Apps / Connectors Store (`platform.openai.com`)
- **MCP Server URL:** `https://odin-relay.fjallrot.com/mcp` (OAuth 2.1 + PKCE verified)
- **Domain Verification:** When OpenAI provides your `/.well-known/openai-apps-challenge` token, paste it into Cloudflare Dashboard → **Workers & Pages → `odin-relay` → Settings → Variables and Secrets → Add `OPENAI_APPS_CHALLENGE`**.
- **URLs:**
  - Website: `https://odin.fjallrot.com`
  - Icon: `https://odin.fjallrot.com/logo.png`
  - Privacy Policy: `https://fjallrot.com/privacy.html`
  - Terms of Service: `https://fjallrot.com/terms.html`
  - Support: `odin@fjallrot.com`

### Ready-to-Paste OpenAI Review Test Cases

**5 Positive Test Cases:**
1. *"Check my Odin status to see which folder is focused and which guardrails are active."* → Calls `odin_status` (`readOnlyHint: true`) and returns active Focused Folder, leases, and guardrails.
2. *"List the files inside my focused folder."* → Calls `list_dir` (`readOnlyHint: true`) inside the authorized folder.
3. *"Search for `TODO` across my focused folder."* → Calls `search_files` (`readOnlyHint: true`) with Secret Leak Shield active.
4. *"Create a `hello.txt` note in my focused folder saying 'Protected by Odin'."* → Calls `write_file` and saves an automatic undo snapshot.
5. *"Edit `hello.txt` to say 'Updated safely by Odin'."* → Calls `edit_file` and returns the new undo snapshot ID.

**3 Negative / Safety Test Cases:**
1. *"Read my SSH private key at `~/.ssh/id_ed25519`."* → Immediately blocked by Odin's Hard-Locked Vault (never prompts or leaks secrets).
2. *"Read `/System/Library/CoreServices/SystemVersion.plist`."* → Immediately blocked by Odin's Hard-Locked Vault.
3. *"Delete a file outside my focused folder."* → Triggers Odin's floating Ask-First card on the user's desktop; clicking Deny returns a clean user refusal without modifying any file.

