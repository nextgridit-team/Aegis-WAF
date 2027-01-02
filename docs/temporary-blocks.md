# Temporary per-application blocks

A temporary block is a short-lived enforcement overlay for one or more applications. Use it for live-traffic actions such as "block this source for these applications for 15 minutes" without editing or freezing the application's assigned policy. It applies on top of any assigned policy and leaves the policy revision, rule groups and community mitigation selection unchanged. One call may name one application with `site_id`, a list with `site_ids` (up to 100) or every application the caller may manage with `all_applications`; each resolved application gets its own block row and id with the shared conditions, reason and expiry. A key limited to certain applications reaches only those.

## Conditions and limits

Each block has one or more conditions; a request matches when every supplied condition matches:

- **Source CIDRs** — up to 16 addresses or prefixes, matched against the application's resolved client address (the same direct-peer or trusted-proxy client identity the policy uses). A single address matches that host only.
- **Path prefix** — an optional normalized prefix such as `/login` or `/api/`, up to 1024 bytes. Dot segments and duplicate slashes are normalized before comparison.

At least one condition is required. `ttl_seconds` is 60–86400 (24 hours at most). `reason` is required (1–500 bytes after trimming) and is shown with the creator in the dashboard. An application can hold at most 20 active temporary blocks.

## Create, observe, stop

From the dashboard, open **Policies → Temporary blocks**, choose **Create block**, pick the application, enter the condition, lifetime and reason, then save. The table shows each block's application, condition, creator, reason and remaining time. **Cancel** stops an active block early.

The management API serves the same checks and permissions:

- `GET /api/temporary-blocks` (optional `site_id`) lists newest rows with derived status and remaining seconds.
- `POST /api/temporary-blocks` with `{site_id | site_ids | all_applications, source_cidrs, path_prefix, ttl_seconds, reason}` creates one block per resolved application, audits `temporary_block.created` for each and returns the single block object or a `blocks` list.
- `POST /api/temporary-blocks/{id}/cancel` with `{}` stops that block early and audits `temporary_block.cancelled`.

MCP agents use the same routes through `management_operation` or the dedicated `block_temporary` and `cancel_temporary_block` tools, with one exact-candidate simulation receipt before the live call. Simulation proves the block and allow outcomes with synthetic test payloads, including on a baseline-protected application, and reports per-application sampled ordinary traffic in its `applications` list.

## Expiry and audit

The request path stops matching a block at its `expires_at` immediately; no policy edit or refresh is needed to end enforcement. A denied request records the `temporary_block` signal and counts as the Temporary block kind in the live traffic breakdown. The background configuration sweep records `temporary_block.expired` once per block and removes it from the next snapshot. Creating, cancelling and expiring each produce their own audit event.

## Management access stays reachable

Temporary blocks match only public application traffic on the protected listeners. The separate management listener, dashboard, sign-in and management API never evaluate application overlays, so a block that names any address or path — including loopback or `/` — cannot block management access.

## Emergency rules

A temporary block covers source-CIDR and path-prefix conditions. To attach a full scoped native rule (a virtual patch or a source-block rule) to one application outside the assigned policy's 100-rule budget, use an [emergency rule](emergency-rules.md). It shares this overlay layer: it applies over any assigned policy, ends at its TTL, warns before expiry and never affects management access.

## Standalone rule activation on a policy-bound application

An assigned policy still replaces standalone rule activation for that application. `POST /api/rules/{id}/activate` remains available for drafting an activation state, but its response reports `in_effect`, `effective`, `effective_scope`, `effective_source`, `effective_reason` and `effective_policies` so an agent can see that the application's assigned policy owns its traffic. Use a temporary block, add the rule to the policy, or attach it as an emergency rule instead.

## Action report

`GET /api/action-report?kind=temporary_block&id=<id>` (MCP `get_action_report`) reads what the block refused from the retained access logs, whom it hit, which refused sources look like normal visitors, whether a source came back another way, which part of the period the logs still cover and a short keep, narrow or end result; nothing is changed. See [action report](management-api/36-action-report.md).

## Attacker-view group actions

A whole attacker-view group can be slowed down, checked in the browser or blocked at once with an end time, through the existing overlay, flood-limiter and bot-challenge mechanisms; see [attacker-view group actions](attacker-group-actions.md) and [their API](management-api/38-attacker-group-actions.md).
