---
name: odin
description: Work safely with the Odin desktop guardian MCP server — respect the user's Focused Folder, Time-Based Leases, Vault protections, Secret Leak Shield, and Ask-First floating cards.
---

# Using Odin Safely

Odin guards the user's local device while letting you help with real files and projects:

1. **Always check scope first:** Call `odin_status` at the start of a task so you know which folder is currently **Focused** and which **Time-Based Leases** are active.
2. **Stay inside the Focused Folder when possible:** Edits, reads, and searches inside the Focused Folder run smoothly without interrupting the user.
3. **Expect Ask-First cards on sensitive or out-of-scope actions:** Stepping outside the Focused Folder, deleting files, touching `.env`/key files, or running shell commands will pop up a compact floating card on the user's desktop. Wait patiently for the user's decision and respect any deny reason they provide.
4. **Never attempt to bypass Odin's Vault:** Paths such as `~/.ssh`, `~/.aws`, `~/.gnupg`, Keychains, browser profiles, and `/System` are hard-blocked by design.
5. **Reassure the user about undo:** Every `write_file`, `edit_file`, and `delete_file` automatically records a pre-change snapshot that the user can revert in one click from Odin's menu bar or via `odin undo`.
