---
category: Added
title: Scoped exceptions accept rule categories and protection settings change for several applications
---

- **Scoped exceptions can name a rule category.** A `scoped_exclusions` entry accepts `rule_categories` (up to 16 signature inventory category labels such as `APPLICATION ATTACK SQLI` or `aegis detection pack`) for a path and parameter instead of listing up to 20 rule ids; the selected set resolves the categories at compile time, so the stored policy keeps the names, unknown categories are refused with `not_in_set` naming the categories the set carries, stacked-policy warnings, tighten-only expiry rules, named edit removal and permission checks apply unchanged, and a rule-set switch preview lists a category the new set no longer carries among the dropped exclusions.
- **One simulated settings change for many applications.** `POST /api/protection-settings/batch` takes `{site_ids, settings}` and applies the same partial settings overlay to every listed application in one transaction, returning `{saved: true, results}` with each application's normalized settings; any missing application or refused field stores nothing for any of them, and one simulation receipt and its `applications` report cover the whole change.
- **Documentation and skill.** The management contract, the agent-access guide and the bundled agent skill describe the category field and the batch settings route.
