# Odin

> *His eyes were everywhere.*

![Odin Demo](assets/demo.gif)

**Odin** is a lightweight, single-binary Rust MCP desktop guardian that runs silently in the background (zero terminal windows, no Dock icon) so AI assistants (Claude Desktop, Cursor, Antigravity, OpenAI Codex, ChatGPT, etc.) can help you build projects and edit files **safely**.

## Key Features

- **Focused Folder (1-Folder Full Access):** Lock Odin onto one project folder via the menu bar (or `odin focus <path>`). Inside that folder, the AI can read, create, and edit freely with zero popups. Everything outside triggers an Ask-First card.
- **Small, Noticeable Floating Ask-First Cards:** On-demand compact top-right floating cards (zero idle GPU/RAM!) showing the exact diff or command, risk level, and one-click actions: **Allow Once**, **15m**, **1h**, **Focus Folder**, or **Deny (with note)**.
- **Time-Based Agreements (Leases):** Temporary scoped permissions (`odin lease ~/Downloads -m 15 -s read-write`) that auto-expire and display live countdowns in the menu bar.
- **User Protection Built In:**
  - **Hard-Locked Vault (+ Custom Vault Folders):** `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/Library/Keychains`, browser profiles, `/System`, Odin's own state, and any personal folders you lock via **Menu Bar → Protected Vault** or `odin vault add <folder>` are always blocked.
  - **Sensitive File Guard:** `.env`, private keys (`*.pem`, `*.key`), and `.git/hooks` prompt even inside a Focused Folder.
  - **Secret Leak Shield:** Detects API keys, private keys, and DB credential URIs on `read_file` and offers **Allow Redacted**, **Allow Raw Once**, or **Deny**.
  - **Silent Auto-Undo Snapshots:** Every AI write, edit, or delete saves an automatic backup so you can undo in 1 click from the menu bar or `odin undo`.
  - **OS-Sandboxed Headless Commands:** `run_command` runs completely headlessly (no terminal window) inside macOS `sandbox-exec` or Linux Bubblewrap (`bwrap`), restricting writes to your Focused Folder + `/tmp` and blocking reads of credential vaults at the OS level.
  - **End-to-End Encrypted Phone Remote & Multi-Device Linking:** Pair your phone via 1-tap QR scan (`ECDH P-256 + HKDF-SHA-256 + AES-256-GCM`) or link Mac, Windows, and Linux computers directly with a 6-digit code—zero central accounts, zero telemetry.
  - **Pause & Revoke All:** Instant panic switches in the menu bar and CLI.

> 📖 **Full Illustrated User Guide:** [odin.fjallrot.com/guide.html](https://odin.fjallrot.com/guide.html)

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

### Pairing Your Phone & Linking Two Computers

Odin has **no central user accounts**—devices link directly with End-to-End Encryption (`AES-256-GCM`):

- **Pair your phone (optional, for remote approvals):**
  1. Click **Odin Eye icon → Paired Devices → Show Pairing Key & QR…** (or run `odin pair`).
  2. Scan the QR code with your phone camera and tap **Connect Now**.
  3. Click **Approve** on your computer (or press **Enter** in a headless terminal).

- **Link two computers (Mac ↔ Linux ↔ Windows — no phone needed):**
  1. On **Machine A** (the computer you want to access, e.g. Linux): run `odin pair` to get a 6-digit code (e.g. `482 917`).
  2. On **Machine B** (where your AI runs, e.g. Mac): click **Odin Eye icon → Paired Devices → Link Another Computer…** (or run `odin link 482917 --name linux`).
  3. Approve on **Machine A** (click **Approve**, press **Enter**, or tap **Allow** on Phone Remote).
  4. Verify with `odin devices` on Machine B—any AI tool can now pass `device: "linux"`.

- **Headless Linux servers (SSH / VPS):**
  ```bash
  nohup odin daemon --headless >/dev/null 2>&1 &
  sleep 1
  odin pair
  ```

### CLI Commands

```bash
odin daemon                         # Start background daemon + menu bar icon
odin daemon --headless              # Start headless background daemon (Linux servers)
odin focus ~/code/my-project        # Give AI full access inside one folder
odin vault add ~/Documents/Taxes    # Hard-lock any personal folder in your Vault
odin lease ~/Downloads -m 15        # 15-minute read/write agreement
odin status                         # Inspect focus, leases, and recent activity
odin undo                           # Restore the last file changed by AI
odin pair                           # Mint a 6-digit E2EE code + scannable QR code
odin link 482917 --name linux       # Link another computer (or Menu Bar → Link Another Computer…)
odin unlink linux                   # Remove a linked remote device
odin pending / odin approve         # Approve requests from terminal on headless Linux servers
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

