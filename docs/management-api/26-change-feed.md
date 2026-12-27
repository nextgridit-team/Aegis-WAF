## Change feed

`GET /changes` (MCP tool `get_changes`, required scope `read`) is one bounded, cursor-based read that answers what changed since the caller's last check, in time order, with the cursor for the next call.
It reads records the gateway already keeps — the administrative audit trail and the alert inbox — and stores no bookmark.

- Parameters: `cursor` (opaque, returned by the previous answer), `minutes` (1–1440, default 60; the starting window when no cursor is given, refused together with a cursor), `limit` (1–200, default 20; the most entries returned from each source) and `site_id` (one application).
  Unknown or malformed parameters return 400.
- Response: `{cursor,from,to,changes,more}`.
  `from` and `to` are the database-clock window the answer covers; `more` is true while a source has entries beyond the page.
  Every entry carries `type`, `at`, the row `id` in its source and `site_id` when the change belongs to one application:
  - `config`: a configuration change from the audit trail, with `actor`, `action` and `resource` (the object the action names).
    A policy edit the automatic canary rollback reverted appears here as `action: "policy.canary_rolled_back"` with the policy id as `resource` (the audit row's `detail` carries the trigger, rates, routes and revision IDs).
    Sign-in and session bookkeeping, per-call agent records, personal credential changes, private saved searches and alert acknowledgements are not changes and never appear.
  - `rule`: a rule, feed or managed-signature update (`rule.*`, `feed.*`, `policy.feed_*`, `signature_set.*`), with `actor`, `action` and `resource`.
    A feed sync is `feed.synced`; catalogue rules added or revised by it are named by the sync's result and by `feed.rule_added` or `feed.rule_updated` entries whose resource carries `feed:<feed id> rule:<catalogue id> <entry id>`.
    Workspace catalogue rules carry no application, so those notices are visible only to workspace-wide callers.
  - `upstream`: a certificate, ACME, DNS-credential or geolocation state change, with `actor`, `action` and `resource`.
  - `incident`: a new inbox alert, with `kind`, `title`, `count` and the alert's `site_id`.
- Cursor: an opaque per-source row-id watermark.
  Delivery is at least once: the watermark only passes rows older than a 30-second settle grace (longer than a write transaction), so a change committed by a slower transaction is never skipped, and an entry newer than the grace is returned again by the following call — deduplicate on `type` and `id`.
  Entries written by any replica are covered by one cursor, and any replica answers a cursor.
  A cursor older than the shorter of the audit retention window and 30 days (alert retention) is refused with 410 and a message naming the window, never an incomplete list; read again without a cursor.
  An answer with nothing to report stays far below 1 KB.
- Permissions and applications: the route requires Read.
  An application-scoped caller (an administrator's application scope or a key's `application_scope`) sees only entries attributed to its applications; workspace-wide entries and objects that belong to several applications are left out, and a named `site_id` outside the scope returns 403.
  A temporary block's `created`, `cancelled` and `expired` entries carry the block's application and are visible to that application's scoped callers.
  An object deleted before the feed is read (a rule, policy or feed) can no longer be attributed to an application, so its `created` and `deleted` entries are visible only to workspace-wide callers.
