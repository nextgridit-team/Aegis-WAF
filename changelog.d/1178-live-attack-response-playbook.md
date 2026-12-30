---
category: Added
title: Bundled agent skill playbook for responding to a live attack
---
- **The bundled `aegis-waf` agent skill now carries a live-attack response playbook.** It joins finding the source, choosing the smallest response (temporary block of one address, rate limit, virtual patch for one path, stricter mode for one application), testing ordinary traffic, applying, confirming and undoing. Every step names the permission it needs, every response has an end time or a recorded undo step, and the flow says when to stop and ask a person, including the check that an address is not a proxy, a CDN, the operator's own network or a shared address with real visitors.
- **A regression test pins the playbook's ordered responses, permission claims, ordinary-traffic test and undo steps** beside the existing skill drift guard, which checks every tool, route and scope claim in the bundled skill against the live catalog.
