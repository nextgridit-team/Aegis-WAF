# Update and recover

## Check what an update changes first

Before you update, check what the new image would change in this installation. Pull the new application image and run its `update-check` command against the running database:

```sh
cd ~/aegis-waf && docker compose pull app && docker compose run --rm --no-deps app update-check
```

The check commits nothing: it reads the database in a read-only transaction, then tries the start-up database steps, the first community rule sync and the configuration load in one transaction that is always rolled back. It holds the same migration lock a start takes until that rollback. It reports in plain words the pending database steps and their expected time, each policy whose rules or settings would change with before and after, settings this build no longer knows, a PostgreSQL version that is too old, and missing rights or free space, and ends with one overall result: **fine**, **look at this first** or **do not update**. It prints no secrets, addresses or host names. Exit codes for scripts: `0` fine, `1` look at this first, `2` do not update, `3` the check could not run. The check is a recommendation; the update below still makes the change.

Nothing updates itself. The one-line install uses `latest`, the newest build: it follows every change on main as soon as it is merged and its build has passed. To update a script installation, run this one command in `~/aegis-waf`:

```sh
cd ~/aegis-waf && docker compose up -d --pull always --no-deps --wait app
```

`--version stable` installs the newest finished release instead; it changes only when a final release is published, not for release candidates, and it does not have the newest features yet — the newest finished release does not serve the dashboard over HTTPS automatically from the first start, so on Docker it installs with the dashboard on `http://localhost` for this computer only and prints the tunnel command. A version tag such as `v1.0.0` stays on that version until you choose another. `--local-only` keeps the dashboard on this computer for any release, over HTTPS when the release supports automatic HTTPS. Both update with the same one command, which pulls the newest build of the tag you installed. [compose.yaml](../compose.yaml) uses `latest` when `AEGIS_IMAGE` is not set; the nightly rebuild of `latest` also refreshes the base image.

| Tag | What you get |
| --- | --- |
| `latest` | Every change on main as soon as it is merged and its build has passed. The newest features and fixes. |
| `stable` | The newest finished release. It changes when a final release is published, not for release candidates. |
| A version tag | Changes only when you choose another version. Choose a version to stay put. Version tags start with `v1.0.0`. |
| A pinned digest | The strictest form of a version. |

To use `stable` or a version tag instead of `latest`, set `AEGIS_IMAGE` in `.env` in the deployment directory:

```dotenv
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:stable
```

## Back up first

Back up the PostgreSQL database and keep the external encryption key with the backup before you update. An update can change the database schema, and going back to an older image needs the backup. From your deployment directory:

```sh
umask 077
docker compose exec -T db pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

Keep `secrets/encryption_key` and the other secret files with the dump. The [backup steps](deployment.md#backups-and-recovery) cover restoring, the encryption key and configuration bundles.

## Update

Use the same Compose overlays and environment overrides you used for deployment. Run this one command in the deployment directory; it pulls the newest build of the image tag in `.env` and starts it while keeping the keys, settings and data:

```sh
docker compose up -d --pull always --no-deps --wait app
```

For a version tag, change `AEGIS_IMAGE` in `.env` to the new version first, read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases), then run the same command. In Dockge, use its update/pull-and-recreate action. CI publishes on main pushes that change application/build inputs, nightly at **07:17 UTC** (the nightly rebuild also refreshes the base image), and on manual runs; final releases also move `stable`. Publishing does not restart your installation.

For reproducible deployment or rollback, pin `AEGIS_IMAGE` to a unique build tag or digest. Preserve the database and secret files, and check schema/feature compatibility before downgrading. See [image publishing](image-builds.md) and [backups](deployment.md#backups-and-recovery). To rehearse an install, restore, upgrade and rollback of a specific published digest on disposable fixtures, follow the [release gate rehearsal](operator-verification.md). Loaded CRS sets stay pinned per policy until you explicitly select or switch to a different stored version; an upgrade makes the bundled version available without changing any policy.

## Go back to an earlier version

Read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases) for the schema version first. A build with the same schema needs only the earlier image: set `AEGIS_IMAGE` in `.env` to the earlier version tag or digest, then run the update command above. A deployment pinned to a digest follows the digest steps in [record, upgrade and roll back](deployment.md#record-upgrade-and-roll-back).

A build older than a schema change needs the database restored from the backup taken before the update. An older build can appear to start on a newer database because its startup schema check only looks for the versions it knows; it does not understand columns or settings added later, and saving configuration through its older API can discard them. Do not put it back in service until the backup is restored. From the deployment directory, with the backup and the original `secrets/encryption_key` present:

1. Stop the application container:

   ```sh
   docker compose stop app
   ```

2. Replace the database with the backup (this drops and recreates the `aegis_waf` database, then restores the custom-format dump):

   ```sh
   docker compose exec -T db psql -U aegis_waf -d postgres -v ON_ERROR_STOP=1 \
     -c 'DROP DATABASE aegis_waf WITH (FORCE);' \
     -c 'CREATE DATABASE aegis_waf OWNER aegis_waf;'
   docker compose exec -T db pg_restore -U aegis_waf -d aegis_waf --no-owner --exit-on-error < aegis-waf.dump
   ```

3. Point `AEGIS_IMAGE` in `.env` at the earlier version (or use a digest), then start it with the same command as an update:

   ```sh
   docker compose up -d --pull always --no-deps --wait app
   ```

4. Sign in and check the applications, policies, certificates and recent access records before serving traffic. The credentials and encrypted values only decrypt with the same `secrets/encryption_key` that was current when the dump was taken.

The release rehearsal runs these same restore steps on its disposable stack and checks that the restored configuration and request decisions match the pre-upgrade state. For an external PostgreSQL server or a different database name, use the equivalent `DROP DATABASE`, `pg_restore` and restore guidance in [backups and recovery](deployment.md#backups-and-recovery).

For database, encryption-key and storage recovery details, see [deployment and operations](deployment.md#backups-and-recovery) and [encryption at rest](encryption-at-rest.md).

## Versioned releases and signed feeds

Releases are cut by pushing a `v<major>.<minor>.<patch>` tag. The release workflow runs the full gate stack, publishes the image with that version tag, signs the image digest, the community rule package and the release descriptor with cosign keyless OIDC, verifies everything it just signed, and opens a GitHub Release with the artifacts and notes stating the schema version and sealed recovery-cache format. A version tag starts with `v1.0.0`, stays on that version because it changes only when you choose another, and pinning its digest is the strictest form of that choice. A final release also points `stable` at the same image, so `stable` always names the newest final release. `latest` follows main, is rebuilt every night and is not a version, and a release run never moves it. [Image publishing](image-builds.md#version-tags-and-signed-releases).

A release candidate is pushed as `v<major>.<minor>.<patch>-rc<N>` (for example `v1.0.0-rc1`). It runs the same pipeline as a practice run and publishes a GitHub pre-release, but it does not assemble the changelog, publishes no `release/vX.Y.Z` branch and does not move `latest`; the [release candidate notes](image-builds.md#release-candidates) list what the practice run covers. The fragments stay for the final release.

The official community feed now requires a valid release signature on both official channels. Upgrade order: deploy an image with this verification first, then merge the `release/vX.Y.Z` branch the workflow publishes so the channel for that release's schema serves the signed descriptor and package — after that, official feed syncs verify it and custom sources keep working. Until the first signed descriptor is merged into a channel, official feed syncs report a signature error and keep the last synced catalogue; protection is unchanged. Older binaries cannot parse a signed schema-5 descriptor, so do not merge a release branch before every replica runs a verifying image. Custom catalogue URLs are unaffected and are surfaced as untrusted sources. [Feed signing and source trust](rule-feed-distribution.md#release-signing-and-source-trust).

## PostgreSQL driver pgx v5.14.1 upgrade

The PostgreSQL driver `github.com/jackc/pgx/v5` moves from v5.9.2 to v5.14.1, which includes the seven published advisories fixed between v5.10.0 and v5.14.1. Aegis uses the extended query protocol, sets no `require_auth`, `channel_binding` or `sslcertmode` option, and copies only small text fields, so the simple-protocol, authentication-bypass and oversized-`CopyFrom` issues do not affect it. PostgreSQL 14 is no longer supported by the driver; the supported deployment is PostgreSQL 18.

- **`sslmode=verify-ca` without a root certificate now verifies the host name.** Previously such a connection verified the server certificate against the system roots without checking the host name. Connections whose host does not match the server certificate now fail. Configure `sslrootcert` (or `~/.postgresql/root.crt`) with the server's CA to keep chain-only verification, or move to `verify-full`, which verifies both the chain and the host name. `verify-ca` with a root certificate is unchanged.
- **Connection strings are parsed like libpq.** A `+` in a URI query value is literal, malformed percent-encoding and NUL bytes are refused, a repeated parameter's last occurrence wins, `#` is ordinary data, `ssl=true` is accepted as `sslmode=require`, and multi-host port lists align by position. In keyword/value strings a backslash escapes the next character and whitespace inside a key is an error. Ordinary `postgres://` URLs using `sslmode=disable` or `sslmode=verify-full` need no change.
- **Pool, `CopyFrom` and type conversion behaviour needs no Aegis setting change.** Background filling of `MinConns`/`MinIdleConns` is capped at 60 seconds, a non-positive `MaxConnLifetime` is unlimited, a zero or negative `HealthCheckPeriod` is refused, `CopyFrom` refuses a field larger than 1,073,741,822 bytes, and date/time, numeric, UUID, interval and float conversions validate their range. Aegis uses the binary extended protocol with bounded values. [PostgreSQL TLS](deployment.md#postgresql-tls).

## Coraza v3.9.0 inspection changes

The image now uses Coraza v3.9.0, which fixes 18 published advisories and matches ModSecurity v2 rule semantics in several places. No Aegis setting or API call changes. The bundled CRS is now v4.32.0; loaded sets stay pinned per policy until you explicitly select the newer stored version. For the maintainer update path — daily check for new stable Coraza and CRS releases, the before/after comparison command and the merge conditions — see [protection updates](protection-updates.md).

- **`@rx` anchors `^` and `$` match the whole value.** Rules shipped by Aegis and the bundled CRS were checked; a pattern that needs per-line anchors writes `(?m)` in the pattern itself. Any detection file or curated/feed rule carrying `@rx` with `^` or `$` changes to the whole-value meaning after the update: add `(?m)` to restore per-line matching, or adjust the anchors. The old default can also be built with the `coraza.rule.regex_multiline` Go build tag, which is not recommended because CRS and ModSecurity expect whole-value anchors.
- **`REQUEST_URI` is percent-decoded once** like `REQUEST_FILENAME`; `REQUEST_URI_RAW` keeps the target as sent. Rules matching encoded text in `REQUEST_URI` should use `REQUEST_URI_RAW`, and rules that applied `t:urlDecode` to `REQUEST_URI` now decode twice.
- **`SERVER_NAME` is normalized** to lower case without port or trailing dot. Aegis already normalizes its request host before setting it; detection files that compare `SERVER_NAME` with uppercase letters or a port should compare the plain lower-case host.
- **Multipart inspection is stricter and uploaded-file collections are keyed by form field name.** Malformed boundaries, quoting and `filename*` parts are rejected by the recommended configuration, and its `SecUploadFileLimit 100` refuses a request with more than 100 file parts (rule 200003); rules targeting `FILES`, `FILES_NAMES`, `FILES_SIZES` or `FILES_TMPNAMES` can use the part's form field name.

## Platform hardening upgrade notes

The 2026-10-25 changes add selective self-hosted CAPTCHA, streaming profiles, optional shared counters, enforced MCP simulation and Prometheus metrics. Existing applications retain their saved profiles, an 8192-byte default stream window and local counters. Hosts without a profile default to Website (`web`). API/SSE profiles use JSON gateway errors and block high bot suspicion without browser CAPTCHA; review bot settings when updating existing streaming hosts. CAPTCHA and response inspection remain opt-in; existing policy definitions, assignments and loaded signature versions are preserved.

Update every serving replica before enabling new shared policy fields or selecting API. Older builds reject the `api` profile; change affected hosts back to `web` before a downgrade. MCP clients must adopt `simulate_rule_impact` and pass its short-lived `simulation_id` for live protection mutations; earlier direct enforcement calls fail without a receipt. Import the updated bundled agent skill. Simulation is not a separate human-approval workflow and does not expand key scopes.

The default Compose file still starts only the app and PostgreSQL. Add the optional Redis overlay or use an existing backend only when choosing shared budgets in System. Shared enforcing counters return 503 on backend failure; there is no silent local fallback. [Shared-state deployment](shared-rate-state.md).

Configuration reloads use atomic snapshots without restarting listeners. Updating the container is a separate operation: a single-replica deployment can be interrupted during replacement. Keep the database and external key backed up, and verify readiness, routing and new requests after the update. [Change history](../CHANGELOG.md) · [Current limits](limitations.md).

## Alerting upgrade

Schema 19 adds encrypted notification destinations, alert rules, an inbox and delivery leases. No destinations or external sends are created automatically (schema 54 adds one cautious inbox-only trigger rule on new installations; existing installations get a one-click offer). Update all replicas before configuring Alerts; a prior binary does not run the new workers. Notification acknowledgement/configuration is independent of the WAF configuration version and does not invalidate protection simulations. The existing database/external-key backup covers notification configuration too. [Setup and retention](alerts.md).

## Shared rule catalogue (schema 20)

Update all replicas before using workspace feeds or catalogue selections. Existing application-bound feeds retain their version 1 draft-import behavior. Schema 20 adds workspace sources and individually versioned catalogue entries. A community subscription is provisioned once if source capacity permits; deleting it persists. It downloads rules but does not assign them or change existing protection. Policies preserve frozen definitions until an explicit refresh/save. Catalogue changes invalidate older MCP simulation receipts. Backup/restore continues to use PostgreSQL plus the external encryption key. [Catalogue operations](rule-feeds.md).

## Policy-owned community controls

Update all replicas before using `community_mitigations`. The baseline gains every available rule from the built-in community source once when this field is absent; other settings and assignments are preserved. The initial reviewed catalogue is bundled for offline availability before network sync. **The baseline enables the multipart and Brotli guards on applications already assigned that baseline, but those guards are technology-scoped: they observe until the policy's `technologies` selection (or the application's own `technologies` labels) names the application's stack, so benign uploads keep passing** — review legitimate upload requirements and list the matching technology in Policies or on the application when those guards should enforce, or disable incompatible selections. Custom policies retain their current behavior; new custom policies default community controls off. Subsequent choices/disabling survive restart. A baseline whose upgrade would exceed the 100-rule policy or 10,000-distinct-assigned-rule budget keeps its existing protection; community controls start disabled with an audited capacity event instead of breaking snapshot loading. Feed-derived legacy group rules retain scopes and can be controlled from the policy switch. Feed pages no longer apply rules. Definitions remain pinned until explicit refresh/save.

## Assigned rule instances (10,000)

Policy saves and configuration loads allow up to 10,000 distinct assigned rules across the workspace; each policy still holds at most 100 rules. Applications sharing a policy share its compiled rules, so the ceiling counts each distinct rule snapshot once instead of one instance per application. Existing configurations below the limit keep working with no change. The limit is checked when a policy is saved and when a replica loads the stored configuration.

**Upgrade note (downgrade check and way back).** Releases before this change refuse to load a stored configuration above 1,000 assigned rule instances with `stored policy rule capacity exceeded`. A running replica downgraded with more than 1,000 instances keeps serving its last active snapshot and answering traffic from it, but stops applying configuration changes and reports the database refresh as unavailable. Restarted with an expired or missing sealed recovery cache (24 hours), it has no active configuration, fails readiness and answers public traffic with 503 until the stored configuration fits again. Before downgrading to such a release, reduce the workspace to 1,000 assigned rule instances or fewer — unassign policies from applications or remove rules from their policies — or upgrade back to a release that allows 10,000. Releases that count instances rather than distinct rules also refuse a workspace above their own instance ceiling even when its distinct-rule count is small: for example, an older release counts 100 applications on a 100-rule policy as 10,000 instances and any more as over its limit, while this release counts them as 100 distinct rules. Reduce the assignments to the downgraded release's ceiling before switching to it. [Resource limits](resource-limits.md).

## Single shipped community feed

The old official starter subscription is retired once on upgrade and its dashboard shortcut is removed. Previously imported native rules, their history/activation and policy assignments are retained. Custom feeds are untouched. The old version 1 fixture URL remains for compatibility; new subscriptions should use the community release URL.

## Packaged community releases

Upgrade all replicas before relying on schema 3, schema 4 or schema 5 feeds. The two official channels are separate: `rules/community/release.json` and `community-rules.zip` are the published channel for schema 3 and 4 that v1.0 installations read, changed only when a release publishes a signed descriptor there; `rules/community/release-v5.json` and `community-rules-v5.zip` are the schema-5 channel that main builds, embeds and checks, and newer clients read. A release with schema 4 publishes to the old channel and a release with schema 5 to the new one; a candidate changes no channel.

Startup upgrades the exact official workspace URL — the old `manifest.json` or the former `release.json` address — to `rules/community/release-v5.json`; source identity, administrator name and frozen policy selections are retained, and deleted subscriptions stay deleted instead of being recreated. The descriptor points to one checksummed ZIP of individual JSON rules and optional detection-pack files, so a changed sync uses two requests regardless of rule count. Schema 4 adds the detection-pack files; schema 5 adds the curated selection and permits rule schema 2 retirement metadata. New binaries accept schema 3, schema 4 and schema 5 releases, and each official channel accepts only the schemas it serves. Custom version 2 sources remain supported. The official old manifest is a frozen compatibility snapshot rather than the update channel.

The schema-5 release (currently 100 rules, including the detection pack and curated selection) ships with fresh installations; broad endpoint-containment rules can reject legitimate product operations. Existing policy copies are not automatically expanded by sync. Review coverage in Policies before changing selections or refreshing. This transport change does not raise the 100-rule policy or distinct-assigned-rule budgets and does not require another database schema migration. [Distribution and bounds](rule-feed-distribution.md).

## Rule retirement metadata and recommended selection (schema 65)

Schema 65 adds `rule_feeds.selection`, storing the release descriptor's curated default selection; no existing row or policy is rewritten except the one-time selection upgrade below. The curated selection also travels inside the signed package (`selection.json`) and must equal the descriptor's `selection`, so the release signature covers the default a following policy adopts. Upgrade every serving replica before publishing a schema-5 release: older binaries reject that descriptor cleanly and keep their last-good catalogue.

**Upgrade note.** Following policies without a stored choice keep **All available**, the rules they had before, and so does the shipped Baseline protection policy: the update never takes community rules away from an existing policy. The curated Recommended set (42 of the 100 shipped rules: the 40 request-pattern mitigations plus the technology-scoped Brotli and multipart guards) is offered instead of applied: the dashboard Policies page and the policy reads for agents carry `community_selection_offer` with the counts of rules that would go and recommended rules in the list, the rule list on one policy read, and the recorded-traffic preview at `GET /api/policies/{id}/rule-set-update?community_selection=recommended`, and switching is the ordinary policy update with `selection: "recommended"`. Installations that already ran an earlier v1.1 build which moved following policies to Recommended keep that stored choice and show a notice with one click to **All available** (`selection: "all"`) or **Keep recommended**. The moved-policy notice rests on a durable marker recorded from the migration audit rows while they exist, so audit log cleanup never hides it and a new installation never shows it. Pinned selections, disabled switches, Observe/Off modes and assignments are unchanged, and existing complete official selections that upgrade from the pre-follow format keep the explicit All available set. Retired rules stay selectable in pinned copies and named successors are visible in the catalogue and policy editor. [Retirement and selection policy](rule-feed-retirement.md) · [Rule feeds](rule-feeds.md).

## Sensitivity and curated managed sets (schema 21)

Back up PostgreSQL and retain the external encryption key before updating. Upgrade all serving replicas before selecting curated managed sets. Schema 21 adds nullable curation metadata; existing policy values, assignments and installed source bytes are preserved. Sensitivity is a dashboard macro over the existing three fields and needs no policy-value migration. Existing Standard values (paranoia 1, inbound 5, outbound 4) display as 2; unmatched combinations display Custom. New dashboard policies start with a loaded original source and Observe. The included baseline keeps its saved mode and selection.

Curated artifacts retain source ID/version/digest, selected detection IDs and frozen source files with generated removal overlays. They become active only after an explicit policy save. Source/image updates do not replace those references; use Review upstream, save another artifact and adopt it explicitly. Sparse selections require compatibility and score tuning. MCP policy changes still require a fresh simulation receipt. Refresh the bundled agent skill/contract when updating clients. [Managed-set guide](managed-signatures.md#sensitivity-and-curated-sets).

Use a compatible backup/image for rollback once curated sets are in use. Older editors do not expose their selection/provenance; do not use an older build to manage them. A deployment pinned to a local review image with `pull_policy: never` will stay on that image: restore its backed-up registry image and pull policy only after a compatible published build is available. Registry publication alone does not update a running stack.

## Policy rule-action upgrade

The policy action-ceiling fix honors native rules saved as Observe inside Block policies. Existing community selections gain an explicit Follow policy setting and retain their enforcement. The migration records a new revision for each affected policy; reload any open policy editors before saving. Historical revisions remain intact.

Recovery snapshot format 1 is rejected because it contains overwritten rule actions. The first startup after this upgrade requires PostgreSQL; it rebuilds and writes a format 2 cache when disk caching is configured. Subsequent restarts can use the new cache normally.

## Feed growth caps and budget

Two environment bounds cap what rule feeds can grow a deployment by; both default to 2,000 and fail closed at load when set outside their bounds (`RULE_FEED_SOURCE_LIMIT` 1–2,000 per source; `COMMUNITY_RULE_BUDGET` 1–20,000 workspace total). Enforcement happens inside the sync transaction: an over-cap import is refused with the counts named, the error is recorded on the source (the existing feed-stale alert carries it), and the last-good catalogue is retained. Caps are growth bounds, not incumbent bounds — same-size replacements and shrinks always apply, so tightening a cap never wedges a source at its current size. Lowering a source limit below the official feed's current size pins that source to its last synced release; the recorded error says so. The build-bundled baseline seeds with the caps exempt so tight values cannot brick first boot. [Growth policy](rule-feed-distribution.md) and the capacity surface (`GET /api/policy-capacity`).

## Policy stacking and client fingerprinting (schema 32–33)

Schema 32 removes the per-site assignment uniqueness constraint: policies assigned to the same client scope now stack and compose at compile time, so a second default assignment joins the scope instead of displacing the first. Existing single-assignment deployments are unaffected — the scope composes identically with one member. Stacked scopes recompose on the next save or refresh; no data migration runs. Sealed recovery caches move to format 5 (per-binding contributors with restore re-validation): the first startup after upgrade requires PostgreSQL to rebuild the cache, and format-4 cache files are rejected. Do not downgrade past this point with adopted stacks; use a configuration/database backup for rollback.

Schema 33 adds `access_logs.client_fingerprint` for the opt-in client TLS fingerprinting identity. The column defaults empty and requires no operator action; applications record a value only after Client TLS fingerprinting is enabled per application.

## Deception robots.txt option (cache format 17)

Adding `deception.robots_txt` moves the sealed recovery cache to format 17 so a restored cache keeps the compiled refresh interval; the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL. No schema migration is required, no stored policy changes on upgrade or load (the option is off by default), and a stored `client_risk.weights` object without `robots_ignored` compiles with weight 4 until saved with an explicit value.

## Policy canaries and canary credentials (schema 42–43)

Schema 42 adds the policy-canary tables and schema 43 the per-policy canary-credential table; both are additive and require no operator action. Sealed recovery caches move to format 9 (format 8 added policy canaries, format 9 the per-binding canary credentials): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL, so open canaries and minted credentials survive the upgrade.

## Policy canary rollback (schema 60)

Schema 60 adds the rollback-trigger state to `policy_canaries` (the configured multiple, the post-promotion watch, the assigned applications, the captured baseline routes, the rollback trigger and detail), the `dimension` column on `canary_samples` for the policy-rules comparison, and an optional structured `detail` on `audit_events`; the canary status constraint admits `rolled_back`. All changes are additive and require no operator action. Sealed recovery caches move to format 15 (the policy-rules dimension of an open canary's shadow, per-policy WebSocket control settings and rule set watch shadows): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL, so open canaries keep their policy-rules comparison, policies keep their WebSocket control settings and open watches keep their candidate comparison.

## API contract validation (schema 44)

Schema 44 adds the `access_logs.api_contract_violations` column for Observe-mode API contract validation; the column defaults to an empty list and requires no operator action. Sealed recovery caches move to format 10 (compiled per-application contracts): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL.

## API contract enforcement (schema 70)

Schema 70 adds the `api_contract_enforcement` table for optional per-application API contract enforcement; it is additive and existing applications have no row, so they keep the Observe-only behavior and require no operator action. Sealed recovery caches move to format 16 (per-application API contract enforcement settings): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL.

## Cloudflare edge blocklist (schema 71)

Schema 71 adds the blocklist columns on `cloudflare_connections` and the `cloudflare_blocklist_entries` and `cloudflare_zone_rules` tables for the shared Cloudflare blocklist and allowlist; it is additive and existing connections keep no blocklist configured, so they change no traffic until an operator saves one. Sealed recovery caches move to format 18 (Cloudflare edge blocklists): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL.

## Cloudflare automatic edge blocks (schema 72)

Schema 72 adds the `auto_block_mode` column on `cloudflare_connections` (default `off`) and the `cloudflare_auto_blocks` table for automatic edge blocks; it is additive and existing connections keep automatic blocks off, so they record and send nothing until an operator chooses watch or on. Sealed recovery caches move to format 19 (Cloudflare automatic edge block mode): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL.

## Application access signed identity token (schema 73)

Schema 73 adds the `application_identity_signing_keys` table for the optional signed identity token; it is additive and the option is off by default, so existing applications are unchanged and require no operator action. Sealed recovery caches move to format 20 (application identity token signing keys): the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL.

## Cloudflare Under Attack switch (schema 74)

Schema 74 adds the `cloudflare_under_attack` table for the manual emergency Under Attack switch; it is additive and existing connections have no switch, so they change no traffic until an operator turns one on. The sealed recovery cache format is unchanged and no operator action is required.

## Calm unsigned build notice on the official rule source (schema 75)

Schema 75 adds the `notice` column on `rule_feeds` (default empty) for the calm sentence shown while a development build's own rule release is newer than the last signed release; it is additive and existing sources keep no notice, so no operator action is required. The sealed recovery cache format is unchanged.

## Deception hidden link option (cache format 21)

Adding `deception.hidden_link` moves the sealed recovery cache to format 21 so a restored cache keeps the compiled route list; the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL. No schema migration is required and no stored policy changes on upgrade or load (the option is off by default; only a policy that saves `hidden_link` routes turns it on).

## Deception honeypot field option (cache format 22)

Adding `deception.honeypot_field` moves the sealed recovery cache to format 22 so a restored cache keeps the compiled route list; the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL. No schema migration is required and no stored policy changes on upgrade or load (the option is off by default; only a policy that saves `honeypot_field` routes turns it on). A stored `client_risk.weights` object without `honeypot_field` compiles with weight 8 until saved with an explicit value.

## Application protection status and Observe defaults

Updating adds a built-in **Baseline protection (Observe)** policy and the server-computed `protection_status` shown in Applications, the dashboard and MCP. New applications created after the update default to that Observe baseline; existing applications keep their exact policies, assignments, local settings and modes. The upgrade test verifies that an installation without the Observe baseline gains it unassigned while existing policy snapshots are unchanged, and the backup/restore test verifies exported and imported applications keep their assignments and protection settings. No schema migration is required.

The protection state is derived from the gateway's own policy selection, stacking and client-address composition. A policy that cannot be loaded or evaluated lowers the state with a reason instead of reporting Protected; local rate limits and bot checks alone never count as inspection. One-click fixes read and write through the normal policy API with revision checks, the caller's permission and audit events. Update every replica before relying on the new fields or fix actions; older builds ignore unknown response fields and cannot display the server state. A changed policy is audited as `policy.protection_blocked`, `site.protection_started_watching` or `site.protection_started_blocking`; a cloned baseline is audited as `policy.created`.

## Restore recovery state (schema 45)

Schema 45 adds `sites.recovery_pending` (default false), `sites.recovery_dependencies` (default empty list) and `sites.recovery_enable` (default false, internal restore intent) for applications restored from a configuration bundle. Existing rows are unaffected and need no operator action; the sealed snapshot cache format is unchanged. Configuration bundles now export version 2 with each application's `access_required` marker; version 1 bundles still import. Version 3 exports also carry `access_exceptions` for each application, applied on restore only when the source required access and the target already has an enabled gate. After upgrading, applications restored from a bundle without a certificate private key or access gate stay disabled until the dependency is restored or explicitly waived (see [Restored applications in recovery](deployment.md#restored-applications-in-recovery)).

## Traffic-log retention default (schema 48)

New installations keep traffic logs and captured samples for 24 hours by default instead of six hours; an upgraded installation keeps the value it already stored, including a six-hour value that was never changed. Schema 48 changes only the `log_settings.retention_hours` column default and never rewrites the stored row; an upgrade test starts from a stored six-hour value and confirms it is unchanged. Change the setting under **System → Logs & retention** or with `PUT /api/log-settings`; raise the audit window in the same change if the traffic window exceeds it. Measured storage on PostgreSQL 18.6 with 100,000 stored requests (90% allowed, 10% blocked, all `access_logs` indexes) is about 84 MiB per 100,000 requests. At 10 requests per second, six hours is about 216,000 requests (about 180 MiB) and 24 hours is about 864,000 requests (about 720 MiB); optional captured samples add to this. [Logging and retention](logging.md).

## Client-risk deception weight notice (schema 49)

Schema 49 adds the additive `policy_notice_decisions` table for the per-policy choice between restoring default `trap_path` and `canary_trip` weights and keeping them off. No stored policy, revision or history is changed on upgrade or load; affected policies show a notice on the Policies page until an operator chooses. Only **Restore defaults** writes new weights and does so through the normal policy save; **Keep them off** leaves the policy untouched and remembers the choice. The sealed snapshot cache format is unchanged.

## Simulation receipt dependency (schema 50)

Schema 50 adds two additive columns to `mcp_simulations`: the application ids a receipt covered and the digest of the stored configuration those applications depended on, including the shared catalogue and signature inputs. Receipts no longer require the global configuration version to stay unchanged, so an unrelated change such as creating an unused address object or editing another application no longer voids them; a change to a depended-on setting still refuses the receipt with HTTP 428. Rows written before the upgrade carry no digest and are refused (they expire within two minutes anyway). No other table or the sealed snapshot cache format changes, and no operator action is needed.

## Default alert rule and offer (schema 54)

A new installation starts with one cautious enabled blocked-volume rule, **Unusual blocked requests** (4 blocked requests in 5 minutes, 15-minute cooldown, all applications, no destination). A destination is still never created automatically, so without a configured destination an alert only appears in the dashboard inbox and nobody is notified. Existing installations are not changed by the upgrade: no rule is added, edited or removed. Their Alerts page shows a one-time offer that creates the same rule with one click or dismisses the offer for good; the additive `alert_rule_offers` table remembers that choice. The sealed snapshot cache format is unchanged and no operator action is required. [Alerts](alerts.md).

## Application technology labels (schema 59)

Schema 59 adds `sites.technologies` (default `{}`) so an application can carry optional stack labels — 1–64 byte values, at most 16, no duplicates — naming what it runs. Existing applications read as an empty list and keep the assigned policy's `community_mitigations.technologies` labels as their fallback, so no existing enforcement changes on upgrade. An application's own labels take precedence for technology-scoped catalogue guards, and `GET /api/sites?technology=<label>` or MCP `list_applications` with `technology` selects labelled applications without reading policy specs. A site PUT that omits `technologies` preserves the stored labels; configuration bundles carry the labels and an older bundle without the field leaves existing labels untouched. No operator action is required.

## ACME Renewal Information and certificate alert rules (schema 62)

Schema 62 adds the ARI columns on `certificates` (`ari_window_start`, `ari_window_end`, `ari_suggested_at`, `ari_checked_at`, `ari_next_check_at`, `ari_failures`) and the additive `certificate_rule_offers` table. Existing ACME certificates are checked for renewal information at the next worker tick; an unreachable or invalid answer keeps the existing renewal window, and no certificate material is changed by the upgrade. A new installation now seeds three enabled inbox-only rules — **Unusual blocked requests**, **Certificate close to expiry** (following each certificate's renewal schedule) and **Failed certificate renewals** — and no destination. Existing installations are not changed: they are offered the two certificate rules once, which creates both with one click or dismisses the offer for good; a rule an administrator deletes stays deleted. The sealed snapshot cache format is unchanged and no operator action is required. [Certificates](certificates.md), [Alerts](alerts.md).

## Under attack switch (schema 76)

Schema 76 adds the additive `site_under_attack` table for the per-application Under attack switch. Existing installations have no switch, so no traffic changes until an operator turns one on. The sealed recovery cache format moves to 23 so a restart from the cache keeps active switches; the first startup after upgrade rejects an older cache and rebuilds it from PostgreSQL, so start every replica on the new build before relying on the switch. No saved policy or protection setting is changed, and no operator action is required.
