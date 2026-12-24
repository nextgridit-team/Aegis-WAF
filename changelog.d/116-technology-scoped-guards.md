---
category: Changed
title: Technology-scoped guards and follow-mode deselection
---

- Catalogue rules may publish a `technology_scoped` flag with their `technology` labels. `php-multipart-request-guard` (revision 2) and `node-brotli-request-guard` (revision 3) ship scoped: they enforce only when a policy's `community_mitigations.technologies` lists a matching label and observe otherwise, so upload-dependent applications accept benign multipart/Brotli posts without disabling the guards. Following policies (including the shipped baseline) adopt the revised rules on their next successful sync and observe until the technology is selected; pinned policies keep their frozen snapshots until refreshed. Omitted `technologies` preserves the stored selection on update, and an explicit empty list clears it.
- Follow-mode policies record `deselected` rule IDs when a policy write submits `rule_ids` without an official rule. The deselection applies immediately, survives later syncs (no silent resurrection) and clears on re-selection. `POST /api/rule-feeds/{id}/sync` now summarizes the outcome with `policies_updated` and `rules_deselected` alongside `synced`, and the policy editor exposes an **Application technologies** field. [Policies](docs/policies.md), [rule feeds](docs/rule-feeds.md).
