---
category: Fixed
title: Agent skill permissions reference matches the operation catalog
---
- **The bundled `aegis-waf` agent skill permissions reference is back in line with the management API and MCP operation catalog.** Request-log tools are now listed under Evidence instead of Read, and the reference documents per-application key scoping (`application_scope`), tighten-only keys and the `max_active_blocks` / `max_exclusion_seconds` caps.
- **A regression test compares every tool and route named in the skill against the live catalog,** so the bundled documentation cannot drift from the code again.