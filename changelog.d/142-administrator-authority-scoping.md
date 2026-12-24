---
category: Added
title: Per-application administrator authority scoping
---

- **Administrators can be limited to explicit application sets.** An administrator record now carries an application scope: `all` — the default, and the scope every existing administrator keeps — or an explicit array of application ids, set at creation (`POST /administrators` with `application_scope`) or later (`PUT /administrators/{id}/scope`, owner-only; an administrator cannot change their own scope). The scope is loaded with the session and enforced by the gateway on every request before any handler runs, fail closed: a scoped administrator may operate only on their applications (sites, per-site settings, application access, custom rules, policies, rule feeds, log reads filtered by an in-scope `site_id`), while workspace-wide authorities, unfiltered collection reads and unresolvable objects are denied with 403. Self-service (password, MFA, sessions) is unaffected, and changes bind existing sessions immediately. `administrator.created` and `administrator.scope_changed` audit rows record the role and scope context.
- **Upgrade note (schema 35).** Existing installations add the `application_scope` column with the default `"all"`; every pre-existing administrator keeps full authority until an owner narrows them explicitly.
