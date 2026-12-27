# Rule catalogues and source subscriptions

Workspace catalogues share independently versioned rules across policies. Each rule remains an independently versioned JSON file. A small release descriptor points to a checksummed ZIP containing those files; there is no growing hand-maintained rule index. Policies can follow the official Aegis feed automatically or retain individual pinned selections for manual review.

## Enable mitigations in a policy

1. Open **Policies → Edit → Community mitigations**.
2. Turn on **Enable community mitigations**, then choose the **Official update set** (**Recommended** or **All available**) for a following policy, or check **All available mitigations** / individual rules for a pinned selection. Search by CVE or name and expand coverage/compatibility notes before enforcing. Retired rules stay visible with their successor named.
3. Save the policy. Turning the switch off preserves its selection but disables all catalogue mitigations for that policy; turning it back on restores the selection. Set **Community enforcement** to Follow policy, Observe or Block. Follow policy retains the existing behavior; policy Observe and Off always cap enforcement.
4. Enable **Follow official feed automatically** to adopt new and revised official rules and remove withdrawn ones on successful sync. Following adopts the publisher-reviewed **Recommended** set by default; choose **All available** to adopt every active official rule (both choices stay capped at 100). Leave it off for a pinned selection, using **Refresh selected mitigation snapshots** when ready to adopt revisions. **All available mitigations** alone selects only the current catalogue. Custom sources stay pinned. In follow mode, unchecking an official rule keeps it deselected: the next sync re-applies the selected set without resurrecting it, and the sync summary reports how many rules stay deselected. A retired rule with a named successor is replaced in place by its successor on sync (audited as `policy.feed_rule_retired`); pinned policies keep the retired snapshot and only show the successor. Fill **Application technologies** with the application's stack labels (for example `php, nodejs`); guards published as technology-scoped enforce only when a listed label matches their technology and observe otherwise.

The shipped **Baseline protection** policy enables the curated Recommended community set (42 of the 100 shipped rules), alongside CRS. The reviewed initial rules are bundled into the application, so this does not depend on a successful first network sync. On upgrade, the baseline receives this field once if absent and existing following policies move to the Recommended update set once; its other settings and assignments are preserved. **Upgrade note:** the previous baseline enabled all 100 community rules, including endpoint-containment guards; after the upgrade it adopts the Recommended set. Choose **All available** in **Official update set** if every active rule is required. The baseline follows the official feed automatically. On upgrade, complete official selections are migrated to following with the explicit All available set; individual selections and scoped groups remain pinned. The frozen pre-follow 95-rule set is recognized even if a newer catalogue was already downloaded. Explicit pinned settings, disabling, Observe/Off modes and assignments survive restarts. Custom policies start with community mitigations off.

**Review compatibility before assigning the baseline:** the catalogue's 100 rules include 53 broad endpoint-containment guards and 5 partial HTTP-containment guards that disable legitimate operations. The Recommended set excludes those and keeps the 40 request-pattern mitigations plus the technology-scoped Brotli and multipart guards (which observe unless the matching technology is listed). The curator records that choice in `rules/community/selection.json` for every release. The [100-CVE research inventory](research/kev-20261026/README.md) distinguishes request patterns from containment options and records coverage limits. Pinned policies retain their selected snapshots. A following policy explicitly set to All available receives every active rule; review compatibility first.

**Rules → Rule feeds** manages subscription URLs, sync and read-only catalogue review. A successful official sync also updates following policies. The Aegis community subscription is provisioned once; deletion persists, and **Use Aegis community feed** can add it again. Removing the source pins and retains published copies, including the baseline's copies.

The catalogue contains 93 KEV-researched rules covering request patterns or endpoint containment for 100 distinct CVEs, alongside the .NET/Node.js Brotli and PHP multipart guards and five [November 10 guards](research/community-20261110.md). The active set sits at the 100-rule per-policy ceiling: adding the 101st active rule requires retiring one with a named successor (net zero), which stays in the archive and is substituted for following policies. The [retirement and selection policy](rule-feed-retirement.md) explains the schema-2 retirement metadata, the curated Recommended set and the All available choice. These are **partial mitigations, not substitutes for vendor fixes**. Review coverage and false-positive notes in the policy picker; inclusion in KEV does not prove that a WAF can prevent every exploitation path.

For **CVE-2026-111497**, select **.NET and Node.js Brotli request guard** (stable ID `node-brotli-request-guard`, revision 3). It matches declared `Content-Encoding: br` uploads, including case variants and encoding lists, without matching `Accept-Encoding` response negotiation. The guard is technology-scoped: it enforces only when the policy's **Application technologies** includes `dotnet`, `aspnetcore`, `nodejs` or `brotli`, and observes otherwise. This broad guard also matches legitimate Brotli uploads; it does not identify exploit bytes or cover outbound downloads and unlabelled compressed files. Revision 3 adds the technology scope; earlier revisions covered the same request pattern. Sync the feed, review and refresh the selected policy copy, then save with the intended technology selection and community/policy enforcement mode. See [research and coverage](research/cve-2026-111497.md).

Public subscription URL:

```text
https://api.github.com/repos/nextgridit-team/Aegis-WAF/contents/rules/community/release.json
```

![Community catalogue showing individual rule revisions, CVEs and compatibility risks](screenshots/rule-catalogue.png)

## Sync and policy updates

The first scheduled check runs within 30 seconds, then every 12 hours. The following-mode upgrade queues an immediate scheduled check; all replicas need the updated application before relying on automatic adoption. **Sync now** checks immediately. PostgreSQL coordinates checks across replicas; no extra worker container is required. The page shows errors, last success and next check. Failed downloads, checksum failures, invalid rules, failed regression vectors and revision conflicts preserve the complete last successful catalogue. Checks use ETags when available.

Policies retain versioned rule definitions and source provenance. With `update_mode: "follow"`, the official source's validated additions, revisions, retirements and withdrawals are applied to enabled following policies in the same transaction as the catalogue. `selection` chooses the Recommended set (the default) or `all`; a retired rule with a successor is replaced in place with the successor's current snapshot (duplicates are dropped), and the sync records `policy.feed_rule_retired` naming the policy id and the old and new rule IDs. Enforcement still follows the existing community and policy modes; disabled selections are not updated or enabled. Re-enabling a following selection resolves the latest catalogue. Custom-source selections remain frozen. A following operator may keep individual official rules deselected by submitting `rule_ids` without them: the deselection applies immediately, is recorded as `deselected` rule IDs in the stored policy, survives every later sync and clears on re-selection. Successful changes create policy history and `policy.feed_updated` audit events. Unchanged releases/ETags do not duplicate revisions; `POST /api/rule-feeds/{id}/sync` and the feed-worker syncs summarize the outcome with `policies_updated` and `rules_deselected` counts.

Pinned policies keep their definitions until explicitly refreshed. An ordinary save preserves pinned copies. Review shows **Update available** for outdated copies. Use **Refresh selected mitigation snapshots**, **Refresh selected rule snapshots from the library**, or targeted API refresh IDs. Rollback restores the chosen definitions and sets following to **pinned**, preventing a later sync from undoing the rollback. Removing the official source also pins its followers and retains their definitions.

Every change is serialized with policy writes. Invalid packages, regression failures, conflicting revisions or policy-capacity failures abort the entire catalogue/policy transaction and leave last-good protection active; the feed shows an error. Changed definitions invalidate MCP simulation receipts. Published changes propagate through the usual two-second snapshot refresh. MCP policy writes, including enabling following, require simulation of the exact mutation.

## Publish your own per-rule feed

Choose **Add source**, a name and public HTTPS URL, and **Workspace catalogue · all policies**. Publish `release.json` and its ZIP in the same directory. Authors keep separate rule JSON files in the repository; the generated archive carries them to clients. See the [authoring guide](../rules/community/README.md) and [distribution design](rule-feed-distribution.md).

```json
{
  "schema_version": 5,
  "name": "Example application guards",
  "revision": 1,
  "package": {
    "path": "community-rules.zip",
    "sha256": "<64 lowercase hexadecimal SHA-256 characters>",
    "rule_count": 100,
    "size_bytes": 155281,
    "detections": {
      "file_count": 1
    }
  },
  "selection": {
    "recommended": ["example-request-pattern-guard"],
    "rationale": "Reviewed defaults for this release."
  }
}
```

The package has individual `rules/<id>.json` files, optionally organized into subdirectories, may carry `detections/*.conf` detection-pack files counted by `package.detections.file_count`, and for schema 5 must carry `selection.json` matching the descriptor's `selection`. Schema 5 keeps the detection field optional and adds the required `selection.recommended` list (1–100 active rule IDs) with a non-empty `rationale`; the publisher gate validates it and the 100 active-rule ceiling, and packs the same selection document into the archive so the release signature covers it. Older schema 3 and 4 descriptors remain accepted without a selection (they adopt all active rules; a package carrying `selection.json` is refused for them). Supported license notices are `LICENSE` and `LICENSES/nuclei-templates.txt`. Aegis reads the archive in memory without extracting files or running scripts. IDs must be unique across directories. A changed release costs two HTTP requests: descriptor plus package. An unchanged ETag costs one.

Every rule file contains `schema_version: 1` (or `2` when it carries retirement metadata), stable `id`, increasing `revision`, `pack`, `technology`, `cves`, `description`, `affected_versions`, `coverage`, `limitations`, `false_positive_risk`, public HTTPS `references`, a native declarative `rule`, and `tests`. A schema-2 rule may add `deprecated_by` (one successor ID present in the same release) and `supersedes` (the exact inverse list). The release must use a schema-5 descriptor; successors must not be deprecated, chains and mismatches are rejected, and a Recommended selection cannot name a retired rule. Tests include at least one matching and one nonmatching case, with bounded method/path/headers/body and `expected_match`. All cases must pass before a sync commits. The download normalizes action to Observe, clears external evidence IDs and replaces the placeholder application scope when compiling into assigned policies. The policy’s Community enforcement setting determines the requested action, capped by policy mode.

Increment a rule's revision whenever its bytes change; commit the rule file and its tests only — the generated ZIP and release descriptor are rebuilt centrally after merges (the community feed rebuild PR), and `python3 scripts/build-rule-feed.py --check --sources` validates a rule change without them. Lower revisions and changed bytes reusing an existing revision are rejected. IDs use 1–64 letters, digits, dots, underscores or hyphens. Package paths must be relative ZIP paths beneath the descriptor directory, without traversal or query parameters. Unknown fields and malformed documents are rejected.

Limits: 20 sources, 4 KiB descriptor for schema 3/4 (16 KiB for the schema-5 selection), 2000 rules/package, 8 MiB compressed and expanded package, 64 KiB/member, 2–16 regression cases/rule, 30-second overall download and 20-second individual requests. Stored catalogue growth is bounded by two configurable caps: `RULE_FEED_SOURCE_LIMIT` (1–2000, default 2000) bounds the rules a single source may grow to — workspace catalogues and application feeds alike — and `COMMUNITY_RULE_BUDGET` (1–20000, default 2000) bounds the total rules stored across workspace sources. An import that would grow a source or the workspace past its cap is refused inside the sync transaction: the source records the error with the counts, retries in 12 hours and keeps its last-good catalogue — never partial application, never truncation. Caps bound growth, not incumbents: a source already over a lowered cap may still take same-size replacement releases and shrink, while any further growth is refused. The bundled community baseline is seeded from the image (build-bounded) and is not subject to the caps; every network sync is, signed official and untrusted custom sources alike. Removed entries still consume catalogue capacity until their source is removed, which is what the per-source cap counts. The Rules page shows each source's `N of M rules stored` count with an over-cap warning, and `GET /api/policy-capacity` reports the budget; a cap refusal is a recorded sync error, so feed-stale alerts carry the numbers. Policy execution remains separately bounded at 100 effective rules/policy and 1000 assigned rules globally; a larger catalogue does not raise those execution budgets. Full packages are downloaded when changed; delta updates are not implemented.

Checksums verify package bytes against the downloaded descriptor. The official release additionally carries a cosign keyless signature the client verifies against the pinned Aegis release identity; a sync of the official source without a valid signature is refused. **Custom sources are not publisher-verified**: they are labelled as untrusted sources and never inherit official trust, so evaluate the publisher and HTTPS source yourself. This format carries bounded declarative signatures, never executable plugins or remote scripts. NASL, Nuclei, ModSecurity/CRS, Suricata, YARA and arbitrary vendor feeds need an explicit converter.

## Upgrade compatibility

Upgrade the application before relying on schema 3, schema 4 or schema 5 feeds. Schema 5 adds the curated selection and rule schema-2 retirement metadata; older clients reject the descriptor cleanly and keep their last-good catalogue. The exact official workspace subscription is migrated from `manifest.json` to `release.json`, preserving its ID, name and pinned policy copies. Custom URLs and deleted subscriptions are preserved. New binaries retain custom version 2 manifest support (100 entries, 1 MiB manifest, one request/file). The official version 2 manifest is a frozen compatibility snapshot, not the ongoing update channel; older clients should upgrade. Runtime last-good configuration remains available if an older replica cannot read a new feed format.

## Legacy application feeds

The community catalogue is the single shipped source. The official starter shortcut is removed, and its old subscription is retired once on upgrade while retaining imported native rules and their state. The historical `rules/starter.json` document remains available for compatibility, but is not offered as a second built-in feed. Custom application-bound version 1 subscriptions continue working. Choose an application labelled **legacy v1** to use a single JSON document such as [rules/starter.json](../rules/starter.json). Review and **Import pending as drafts** creates disabled, application-scoped local rules with proposed Observe action. Changed candidates import as new drafts; unchanged imports create no duplicate. Older imported rules are not automatically replaced or disabled. These subscriptions do not populate the workspace catalogue.

## URL and network constraints

Public HTTPS on port 443 only. Credentials, query parameters, fragments and redirects are rejected. The downloader validates DNS results for every new connection and connects to the validated IP while retaining hostname TLS verification. Environment proxies cannot bypass these checks. Private-network and authenticated feeds are unsupported. GitHub Contents API URLs use GitHub's raw-content media type; public API rate limits still apply.

## API and permissions

- `GET /api/rule-feeds`, `POST /api/rule-feeds` (`name`, `url`, optional `site_id`; omit or use `0` for workspace, positive ID for legacy)
- `GET /api/rule-catalog`: available workspace rules and stable IDs for policy group selection
- `GET /api/rule-feeds/{id}/items`: definitions, metadata, availability and pinned-policy/update information
- `POST /api/rule-feeds/{id}/sync`, `DELETE /api/rule-feeds/{id}`
- `POST /api/rule-feeds/{id}/import`: legacy sources only
- Policy writes accept `spec.community_mitigations: {"enabled": true, "update_mode": "follow", "selection": "recommended", "rule_ids": [catalogue_rule_id], "technologies": ["php"]}`. `selection` is `recommended` (default for new following policies) or `all`. `refresh_rule_ids` targets snapshot updates; send the current policy revision and complete specification/assignments.

Administrator authentication and write CSRF checks apply. Source creation, successful sync, import and removal are audited without recording rule contents or credentials. MCP exposes the catalogue through the existing scoped management interface; it cannot bypass the required policy simulation gate. See [management API](management-api/README.md) and [agent access](agent-access.md).
