---
category: Added
title: A separate read-only MCP management tool for reads
---
- **Separate read-only management tool.** `management_read` performs GET routes from the existing management catalog with the same scopes, application boundaries, handlers and audit as `management_operation`, refuses every other method including other spellings, and carries the MCP read-only hint for every key.
- **Changes stay on the general tool.** `management_operation` performs mutations, carries hints appropriate for changes, and still accepts GET for existing clients.
- **Skill and guides.** The bundled MCP skill and the management guides now direct reads through `management_read`.
