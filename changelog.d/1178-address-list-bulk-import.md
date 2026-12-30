---
category: Added
title: Bulk address import creates objects and numbered groups in one call
---
- **One call for long lists.** `POST /api/address-objects/import` takes a name and up to 1,024 addresses or networks and creates the address objects and as many numbered groups (at most 128 members each) as needed in one transaction; it is available to administrators and to agent keys with the Configuration scope through the MCP catalog.
- **Dry run and all-or-nothing refusals.** `dry_run: true` reports the plan without writing; every invalid entry is listed with its index and reason and nothing is created. Duplicates are removed, existing objects are reused by value, new objects are named after their normalized address (with a numeric suffix when that name is taken), and existing groups are never changed: a matching numbered group is reused and a name clash with different members refuses the call. The 1,024-object and 128-group inventory limits still apply.
- **No protection change.** Creating objects and groups alone changes no protection; attaching a group to an application or policy keeps its own permission and simulation.
