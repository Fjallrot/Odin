# Odin

> *His eyes were everywhere.*

![Odin Demo](assets/demo.gif)

**Odin** is a lightweight, single-binary Rust MCP desktop guardian that runs silently in the background (zero terminal windows, no Dock icon) so AI assistants (Claude Desktop, Cursor, Antigravity, OpenAI Codex, ChatGPT, etc.) can help you build projects and edit files **safely**.

## Key Features

- **Focused Folder (1-Folder Full Access):** Lock Odin onto one project folder via the menu bar (or `odin focus <path>`). Inside that folder, the AI can read, create, and edit freely with zero popups. Everything outside triggers an Ask-First card.
- **Small, Noticeable Floating Ask-First Cards:** On-demand compact top-right floating cards (zero idle GPU/RAM!) showing the exact diff or command, risk level, and one-click actions: **Allow Once**, **15m**, **1h**, **Focus Folder**, or **Deny (with note)**.
- **Time-Based Agreements (Leases):** Temporary scoped permissions (`odin lease ~/Downloads -m 15 -s read-write`) that auto-expire and display live countdowns in the menu bar.
- **User Protection Built In:**
  - **Hard-Locked Vault:** `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/Library/Keychains`, browser profiles, `/System`, and Odin's own state are always blocked.
  - **Sensitive File Guard:** `.env`, private keys (`*.pem`, `*.key`), and `.git/hooks` prompt even inside a Focused Folder.
  - **Secret Leak Shield:** Detects API keys, private keys, and DB credential URIs on `read_file` and offers **Allow Redacted**, **Allow Raw Once**, or **Deny**.
  - **Silent Auto-Undo Snapshots:** Every AI write, edit, or delete saves an automatic backup so you can undo in 1 click from the menu bar or `odin undo`.
  - **OS-Sandboxed Headless Commands:** On macOS, `run_command` runs completely headlessly (no terminal window) inside `sandbox-exec`, restricting writes to your Focused Folder + `/tmp` and blocking reads of credential vaults at the OS level.
  - **Pause & Revoke All:** Instant panic switches in the menu bar and CLI.

## Quick Install

**macOS / Linux:**
```bash
curl -fsSL https://odin.fjallrot.com/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://odin.fjallrot.com/install.ps1 | iex
```

Or build from source:

```bash
cargo build --release
./target/release/odin install --all
```

The single binary is at `target/release/odin`.

### Preview the Floating Ask-First Card

```bash
./target/release/odin card --demo
```

### Run Silently in the Background (Menu Bar)

```bash
./target/release/odin install
```

This creates a silent macOS LaunchAgent (`~/Library/LaunchAgents/com.odin.daemon.plist`) and prints the MCP config snippet to paste into Claude Desktop, Cursor, or Antigravity:

```json
{
  "mcpServers": {
    "odin": {
      "command": "/Users/home/code/rust/Plugins/odin/target/release/odin",
      "args": ["mcp"]
    }
  }
}
```

### CLI Commands

```bash
odin daemon                         # Start background daemon + menu bar icon
odin focus ~/code/my-project        # Give AI full access inside one folder
odin lease ~/Downloads -m 15        # 15-minute read/write agreement
odin status                         # Inspect focus, leases, and recent activity
odin undo                           # Restore the last file changed by AI
odin pair                           # Mint a 2-min key + scannable QR code (or Menu Bar → Show Pairing Key & QR…)
odin link ODIN-482-K9P -n linux     # Link another computer (or Menu Bar → Link Another Computer…)
odin unlink linux                   # Remove a linked remote device
odin pending / odin approve <id>    # Approve requests from terminal on headless Linux servers
odin devices                        # View paired inbound clients & linked outbound devices
odin unpair --all                   # Immediately revoke all paired remote clients
odin pause / odin resume            # Freeze or resume all AI calls
odin revoke --all                   # Panic switch: clear focus & all leases
```

## License

Odin is dual-licensed under:

- **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** — see [LICENSE](LICENSE). Free to use, inspect, and modify; any distributed or network-hosted derivative must remain open-source under AGPL-3.0.
- **Commercial License** — see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) if you want to use or bundle Odin in closed-source or proprietary software.

Contributions are welcome under the terms in [CONTRIBUTING.md](CONTRIBUTING.md).

