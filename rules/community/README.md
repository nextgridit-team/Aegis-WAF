# Community mitigation catalogue

This directory is the public Aegis workspace feed. `release-v5.json` is main's small schema-5 release descriptor pointing to `community-rules-v5.zip`. `release.json` and `community-rules.zip` are the published schema-3/4 channel that v1.0 installations read; they change only when a release publishes a signed descriptor there, and no rule merge or rebuild touches them. Each source JSON file defines one independently versioned rule. The archive contains separate rule files, not one combined rule. Rule packs are labels used for selecting related rules together, not executable plugins.

Rules are partial mitigations selected in policies; the shipped baseline selects the curated recommended set and automatically follows official updates after upgrading to the following-mode application version. They include compatibility risks and links to upstream advisories. Runtime patching remains necessary. See [operator workflow and coverage limits](../../docs/rule-feeds.md).

Anyone may submit a fork/PR or request a rule. Follow the [reviewed contribution workflow](../../docs/rule-contributions.md); tests do not replace maintainer approval.

## Add or update a rule

1. Copy an existing individual rule file. Use a stable unique ID and matching `<id>.json` filename. New rules start at revision 1; increment an existing rule's revision whenever its bytes change, including metadata or formatting.
2. Describe applicability, coverage, limitations and false positive risk honestly. Include CVEs, technology and public HTTPS primary advisory references. Do not imply full vulnerability coverage from a broad header guard.
3. Use the [bounded native rule format](../../docs/rules.md). The placeholder scope is replaced for assigned applications; the proposed action is Observe. Policy mode controls enforcement.
   A rule that retires another uses `schema_version: 2`, `deprecated_by` (the active successor's ID in the same release) and the successor's inverse `supersedes`. Temporary endpoint-containment guards stay out of the default selection; the curated default list lives in `selection.json`.
4. Include 2–16 regression cases with matching **and** nonmatching requests. Test normal traffic, case variants and near matches. These are harmless matcher inputs, not live exploit attempts.
5. Validate the rule sources without committing generated artifacts:

```sh
python3 scripts/build-rule-feed.py --check --sources
go test ./internal/app -run 'TestCommunityCatalogue|TestCatalogue'
```

`selection.json` lists the reviewed default selection (`recommended` IDs and a `rationale`). The publisher gate applies the 100-rule ceiling to both the active rules and the recommended list, requires a release revision bump when the selection changes, and packs the document into the archive as `selection.json` so the release signature covers it. A schema-5 descriptor whose `selection` differs from that packaged document is refused by the client.

Commit the individual rule file and its tests only. The generated schema-5
package and release descriptor (`community-rules-v5.zip`, `release-v5.json`)
are rebuilt centrally after merges (the community feed rebuild PR), so rule PRs
do not conflict with each other. Never edit the published schema-3/4 channel
files `release.json` and `community-rules.zip`; only a release publishes there.
If you regenerate the schema-5 files anyway, commit the rule, ZIP and descriptor
together and CI runs the full freshness check on your PR instead.

The script discovers individual JSON files recursively, preserves their exact bytes, and generates an archive with stable ordering, timestamps and file modes. It increases the release revision when the package changes. Do not maintain a master rule list. CI validates source/package agreement, independent revisions and regression fixtures; PRs that change only sources are checked in sources mode, and PRs that commit artifacts run the full freshness check. Existing unchanged archives are reused so checks do not depend on the producer's zlib version.

For another host, publish `release.json` and `community-rules.zip` together over public HTTPS and subscribe to the release URL. Keep the relative archive path beneath the release directory. SHA-256 provides consistency, not an independent publisher signature. See [distribution and compatibility](../../docs/rule-feed-distribution.md). `manifest.json` is a frozen legacy v2 snapshot and must not be extended for new releases.
