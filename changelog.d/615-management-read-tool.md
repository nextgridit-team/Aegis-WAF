---
category: Added
title: A separate read-only MCP management tool for reads
---
- **Separate read-only management tool.** `management_read` performs GET routes from the existing management catalog with the same scopes, application boundaries, handlers and audit as `management_operation`, refuses every other method including other spellings, and carries the MCP read-only hint for every key.
- **Interacting operations stay on the general tool.** `GET /api/acme/directory` contacts the CA directory named in its `url` parameter, so `management_read` refuses it and it remains available only through `management_operation`, whose hints ask for confirmation.
- **Changes stay on the general tool.** `management_operation` performs mutations, carries hints appropriate for changes, and still accepts GET for existing clients.
- **Skill and guides.** The bundled MCP skill and the management guides now direct reads through `management_read`.
