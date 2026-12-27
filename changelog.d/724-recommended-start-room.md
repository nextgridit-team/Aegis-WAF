---
category: Changed
title: Agent skill references are read on demand and the recommended start stays under 34 KB
---
- **Skill references on demand.** MCP `get_agent_skill` now returns only the bundled `SKILL.md` start text by default. Pass `{"file":"references/permissions.md"}` for connection setup and error handling, or `{"file":"references/playbooks.md"}` for task templates, tool examples, network and policy semantics and detailed workflows; `{"include_license":true}` still adds the LICENSE text. The downloaded zip still contains every file.
- **Smaller start text.** Scope summaries, simulation before enforcement, operator authorization and rollback stay in `SKILL.md`; detailed single-task guidance and duplicated examples moved into the references. On a 6-policy stack the recommended start (skill, operation list, application and policy summaries, rule schema) reads about 24 KB, and the budget test is lowered from 40 KB to 34 KB without dropping a call.
- **Upgrade note.** An MCP client that read the permissions or playbook text from the default `get_agent_skill` response must now request that `file` by name; the downloaded skill archive is unchanged.
