---
category: Changed
title: Agents get a documented workflow for application field declarations
---

- **Field-declaration playbook.** The bundled `references/playbooks.md` now documents how an MCP agent reads an application's declarations, revision, policy switches (`managed_signatures.declarations` and `declaration_content_types`) and evidence, chooses a narrow declaration for an operator-confirmed need, keeps the whole set on a replacing save, simulates the exact update with legitimate, suspicious and sibling cases, reads the receipt's unknowns, applies with the receipt, confirms readback and propagation, and reverts to the recorded prior set with a fresh receipt. It also states the application-scope and tighten-only key boundaries, the shared policy effects and when to stop and ask a person.
- **Contract notes.** The application field declarations contract area now records that the MCP save is a guarded mutation, that a tighten-only key cannot save declarations, that the workspace-wide list and out-of-scope applications are refused, and that declarations have no history or rollback route.
- **Evidence.** A package test pins the playbook section's steps, fields and limits against the code constants and the existing skill drift guard checks its routes and scopes. A PostgreSQL integration test drives the workflow through MCP: read, missing-receipt refusal, simulation receipt, apply, readback, traffic confirmation, fresh-receipt revert, application-scope refusals and the tighten-only refusal. No product behaviour changed.
