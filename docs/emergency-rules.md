# Emergency rules over an assigned policy

An emergency rule attaches an existing scoped native rule — a virtual patch or a source-block rule — to one application for a bounded time, beside the policy the application already uses. A policy can hold up to 100 community mitigations, which fills its 100-rule budget; the emergency overlay sits outside that budget, so adding a virtual patch or source block never changes the policy revision, rule groups or community selection and needs no copy-and-stack workaround.

Use a [temporary block](temporary-blocks.md) for an inline source-CIDR or path-prefix condition. Use an emergency rule when the guard is a full native rule from the rule library (`POST /api/rules` or `propose_rule`): conditions over method, path, headers, query, JSON body or client address, with an observe or block action.

## Limits and lifetime

- One application may hold at most **5** active or permanent emergency rules. That limit is fixed and enforced on the server; a sixth answers 409 `emergency rule limit reached for this application (5 active)`.
- `ttl_seconds` is 60–86400 (24 hours at most). `reason` is required (1–500 bytes after trimming) and is shown with the creator.
- The rule must belong to the same application (`scope.site_id`), and the same rule cannot be attached twice while active.
- Attaching a rule needs the rule to exist; create a draft with `POST /api/rules` first. Editing the native rule's spec changes what the attached entries evaluate on the next refresh. While an entry is active, moving the rule to another application, rolling it back to a revision from another application, or deleting it answers 409 `rule is attached to an active emergency rule`; cancel the emergency rule first. Cancelled or expired attachments are removed with the rule.

## Attach, extend, make permanent, stop

From the dashboard, open **Policies → Emergency rules**. **Add emergency rule** picks the application and one of its rules, the lifetime and the reason. The table shows the rule, action, reason, creator and remaining time, and offers **Extend**, **Make permanent** and **Cancel** on active rows.

The management API serves the same checks and permissions:

- `GET /api/emergency-rules` (optional `site_id`) lists newest rows with derived status, remaining seconds and the warning flag.
- `POST /api/emergency-rules` with `{site_id, rule_id, ttl_seconds, reason}` attaches the rule and audits `emergency_rule.created`.
- `POST /api/emergency-rules/{id}/extend` with `{ttl_seconds}` adds at most another 24 hours from the current expiry and audits `emergency_rule.extended`.
- `POST /api/emergency-rules/{id}/make-permanent` with `{}` removes the expiry and audits `emergency_rule.made_permanent`.
- `POST /api/emergency-rules/{id}/cancel` with `{}` stops it early and audits `emergency_rule.cancelled`.

MCP agents use the same routes through `management_operation` after an exact-candidate `simulate_rule_impact` receipt, which proves the block and allow outcomes with synthetic test payloads including on a baseline-protected application. A matched entry appears as the `emergency_rule` layer in request explanations and simulation results.

## Warning before expiry

Nothing renews itself. When half the lifetime remains — capped at one hour before expiry — one `emergency_rule_expiring` warning alert appears in the alert inbox and the dashboard marks the entry as expiring, leaving time to extend it or make it permanent. An extension resets the warning for the new expiry.

## Making it permanent with a full policy

Making an emergency rule permanent clears its expiry on the per-application overlay entry; the rule keeps applying exactly as it did while timed. Because the entry stays outside the assigned policy's rule budget, permanence works while the policy already holds 100 community mitigations and removes none of them. The policy revision and spec stay unchanged.

## Expiry, audit and management isolation

The request path stops matching a timed entry at its `expires_at` immediately, even before a refresh. The background sweep records `emergency_rule.expired` once per entry and drops it from the next snapshot. Creating, extending, making permanent, cancelling and expiring each write their own audit event.

Emergency rules match only public application traffic on the protected listeners. The separate management listener, dashboard, sign-in and management API never evaluate application overlays, so an emergency rule never affects management access.

## Action report

`GET /api/action-report?kind=emergency_rule&id=<id>` (MCP `get_action_report`) reads what the emergency rule refused from the retained access logs, whom it hit, which refused sources look like normal visitors, whether a source came back another way, which part of the period the logs still cover and a short keep, narrow or end result; nothing is changed. See [action report](management-api/36-action-report.md).
