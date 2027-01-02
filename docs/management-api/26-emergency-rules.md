## Emergency rules

An emergency rule attaches an existing scoped native rule (a virtual patch or a source-block rule) to one application for a bounded time on the temporary overlay layer.
It applies over the application's assigned policy without changing the policy revision, rule groups or community selection, so an application keeps its policy's selected community mitigations even when the policy already holds 100 community mitigations.
Each application may hold at most 5 active or permanent emergency rules, a fixed limit outside the policy's 100-rule budget; reaching it answers 409 `emergency rule limit reached for this application (5 active)`.
`ttl_seconds` is 60–86400 (24 hours), `reason` is required (1–500 bytes after trimming), and the rule must belong to the named application.
While an entry is active, moving the rule to another application, rolling it back to a revision that names another application, or deleting it answers 409 `rule is attached to an active emergency rule`; cancel the emergency rule first.
While an entry another actor created is active or permanent, a tighten-only key may not change the attached rule's stored specification: the rule edit, rollback, inline policy-save change and spec-changing activation routes answer 403 with code `tighten_only_refused`, and the hint tells the key to create a rule of its own.
An activation that repeats the stored specification only tends the rule's own activation and stays allowed.
A key that created the entry itself, keys without `tighten_only` and administrators keep their editing freedom: the entry enforces whatever the stored rule says.
A cancelled or expired attachment is removed with the rule.

- `GET /api/emergency-rules` (optional `site_id` filter): newest rows first, active entries ahead of ended history — `{id, site_id, rule_id, rule_name, rule_action, reason, created_by, created_at, expires_at, permanent, cancelled_at, cancelled_by, extended_at, extended_by, made_permanent_at, made_permanent_by, status, remaining_seconds, warning}`.
  `status` is `active`, `permanent`, `expired` or `cancelled`; `expires_at` and `remaining_seconds` are absent/zero for a permanent entry; `warning` is true once the entry is inside its pre-expiry warning window.
  Requires the MCP `read` scope.
- `POST /api/emergency-rules`: body `{site_id, rule_id, ttl_seconds, reason}`.
  Returns `{id, site_id, rule_id, expires_at, status:"active"}`, audits `emergency_rule.created`, bumps configuration and enforces the rule on the next snapshot refresh over every assigned policy.
  Requires the MCP `enforce` scope with the usual exact-candidate simulation receipt.
- `POST /api/emergency-rules/{id}/extend`: body `{ttl_seconds}` (60–86400).
  Adds at most another 24 hours from the current expiry, resets the warning so it fires again before the new expiry, audits `emergency_rule.extended` and returns `{id, expires_at, status:"active"}`.
  A cancelled, expired or permanent entry answers 409 `emergency rule is not active` or is refused as permanent.
- `POST /api/emergency-rules/{id}/make-permanent`: body `{}`.
  Removes the expiry and audits `emergency_rule.made_permanent`, returning `{id, site_id, rule_id, status:"permanent"}`.
  It works while the assigned policy already holds its full 100-rule budget because the rule stays on the per-application overlay layer and removes no community mitigation.
  An already permanent entry answers 409 `emergency rule is already permanent`.
- `POST /api/emergency-rules/{id}/cancel`: body `{}`.
  Stops an active or permanent entry early, audits `emergency_rule.cancelled` and returns `{id, site_id, rule_id, status:"cancelled"}`.

A timed entry stops matching on the request path at its `expires_at` even before a refresh; the background sweep audits one `emergency_rule.expired` event per entry and removes it from the next snapshot.
When half the lifetime remains (capped at one hour before expiry) one `emergency_rule_expiring` warning alert appears in the alert inbox and the dashboard marks the entry as expiring; nothing extends or permanent-izes an entry by itself.
The management listener never evaluates application overlays, so an emergency rule never affects management access.
`explain_request` and `simulate_rule_impact` evaluate a matched entry as the `emergency_rule` layer.
