# Contribute a community rule

Anyone can submit rules. Submission does not publish a rule: a maintainer checks
its coverage, compatibility and tests before merging it into the reviewed feed.
Aegis uses declarative WAF matchers, not executable Nuclei templates.

## Submit through a fork and pull request

1. Fork the repository and create a branch from current `main`.
2. Add one `<stable-id>.json` file under `rules/community/`, or update an existing
   file and increase its revision. Prefer one rule per PR. Follow the
   [file-format authoring guide](../rules/community/README.md).
3. Include an upstream advisory, affected versions, exact coverage, remaining
   attack paths and likely false positives. Broad guards must explicitly say
   which legitimate request types they reject. Do not claim complete CVE coverage
   from a content-type/header guard.
4. Add matching, legitimate nonmatching and useful near-match/case/encoding
   regression fixtures. Use harmless synthetic requests, not live exploit tests
   against third parties. Preserve attribution and license compatibility.
5. Run the checks below and commit the individual rule and its fixtures. Do not
   commit the generated package or release descriptor: after merge, a community
   feed rebuild PR regenerates them from main, so rule PRs do not conflict with
   each other. If you do regenerate them, commit the rule, package and
   descriptor together as before — CI then runs the full freshness check on
   your PR. Open a PR using the
   [community-rule template](../.github/PULL_REQUEST_TEMPLATE/community-rule.md).
   Include the command output and explain compatibility tradeoffs. CI runs
   isolated validation without production credentials or external target scans. The official release must also fit the baseline execution budget; increasing catalogue capacity alone does not increase policy capacity.
6. Address review comments. A changed rule needs a higher revision; changes after
   approval require fresh review when the documented branch protection is active.

```sh
python3 scripts/build-rule-feed.py --check --sources
python3 scripts/check-rule-revisions.py --base-ref origin/main --pr
go test ./internal/app -run 'TestCommunityCatalogue|TestCatalogue'
```

For a new file, start revision 1. For any edit to an existing rule's bytes,
including formatting or metadata, increment its revision. The sources check
validates the rules and that the artifacts would build; the revision gate
accepts the untouched release descriptor because regeneration is deferred to
the community feed rebuild PR after merge. Competing rule PRs no longer
conflict: each carries only its source files and tests. Existing entries keep
their stable IDs.
Checks cover bounded rules, required metadata, SHA-256, revisions and positive /
negative regression cases. They do not prove exploit coverage or low false-positive
rates for every application.

## Contribute a detection file

Detection files extend coverage for attack classes where the CRS anomaly engine
has known gaps (NoSQL query operators, LDAP filter injection, mail header and
command injection, template/SSI injection, modern XSS variants). They are
ModSecurity/SecLang syntax under `rules/community/detections/<class>.conf` and
ship inside the same signed release package as the JSON rules, so the submission
path is identical: fork, add a file, run the checks above, open a PR. Commit the
detection file and its held-out cases only; like rule PRs, detection PRs do not
touch the release artifacts. The builder collects `detections/*.conf`
automatically; the community feed rebuild regenerates a schema-5 descriptor
carrying the curated `rules/community/selection.json` default selection. A new
rule is not Recommended until the curator adds its ID there; the publisher gate
rejects a Recommended list over 100 IDs or naming a retired or missing rule.
Retiring a rule uses rule `schema_version: 2` with `deprecated_by` and the
successor's inverse `supersedes`, and keeps the active set at or below 100.

Authoring constraints (the loader enforces the ID band, phase 2, a `msg` action, no disruptive actions, kebab-case `.conf` names and the 64 KiB file size at parse time; the remaining conventions are required by review and the community checks):

- IDs live in the 600000–609999 band, one stable ID per rule, kebab-case file
  names (`[a-z0-9][a-z0-9-]*.conf`), at most 32 files of 64 KiB each per pack.
- Every rule is `phase:2`, `pass`, `t:none,t:urlDecodeUni` (optionally followed
  by `t:lowercase`) and `severity:'CRITICAL'` with a `msg:'...'` summary, an
  `attack-class/<name>` tag and a `paranoia-level/1` tag. Phase 1 is rejected:
  pack rules must score after CRS initialization (rule 901) sets the scoring
  variables and before the blocking evaluation (rule 949) reads them. The
  `urlDecodeUni` transform decodes percent-encoded values for matching — the
  same transform CRS applies to these targets — so a payload sent percent-
  encoded in a placement no parser decodes (multipart part, JSON string, text
  body) reaches the regex decoded, like query and form values already do.
- No disruptive actions (`deny`, `drop`, `redirect`, …). Pack rules only carry
  `setvar:tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}` — the
  policy's mode, paranoia level and thresholds keep deciding.
- Regexes are Go RE2 (coraza): no lookaheads and no backreferences. `^` and `$`
  match the start and end of the whole value, as ModSecurity v2 and OWASP CRS
  expect; a pattern that needs them at each line break writes `(?m)` itself.
- The file's rules apply to every policy with
  `managed_signatures.detection_pack` enabled; operators can exclude a pack
  rule ID like any CRS rule.

Record benign look-alikes as held-out cases (`tests/efficacy/heldout/`) in the
same PR: a detection file whose matches raise the benign block rate is a
regression, not a tuning exercise. Never edit recorded cases to make a number
improve; add new cases instead.

## Maintainer review and publication

Review the actual declarative definition and all compatibility notes. Check the
advisory against primary sources, matcher specificity and bypass/unknown-fact
boundaries, legitimate traffic fixtures, attribution and license. Review CI or
validator changes as carefully as rules. Request changes when the coverage claim
exceeds the matcher or a broad block is not adequately explained.

A maintainer approval is separate from green CI. Merge accepted rules through a
pull request; do not auto-merge submissions solely because tests pass. Merged
individual JSON files and detection sources are picked up when the community
feed rebuild PR regenerates the package and release descriptor, after which they
become available at the main-branch
community URL; main's freshness check enforces that regeneration. Rule-only merges run community validation and the normal main build, which rebuilds and publishes the application image; running installations use feed sync. Application, nightly and manual image builds still depend on community validation. Rejected,
open and unmerged PRs never enter that feed. Fork owners can publish a separate
feed, but that is not the reviewed Aegis community source.

The feed syncs every 12 hours or manually. Operators enable/select rules in
**Policies → Edit → Community mitigations**. The shipped baseline enables every
shipped community mitigation, while custom policies choose their own selection.
Published definitions are pinned; sync alone does not change existing copies.
Updates require an explicit policy snapshot refresh/save. New baseline deployments
receive the bundled reviewed rules before their first network sync.

## Requests and corrections

No Go setup is needed to [request a rule](https://github.com/nextgridit-team/Aegis-WAF/issues/new?template=rule-request.yml)
or [report a false positive / missed match](https://github.com/nextgridit-team/Aegis-WAF/issues/new?template=rule-false-positive.yml).
Include the rule ID/revision, Aegis image version, expected behavior and minimal
sanitized fixtures. A maintainer or another contributor can turn the report into
a reviewed PR. Never publish credentials or private customer traffic.

## Required GitHub administration

**CODEOWNERS and CI files do not enforce review by themselves.** A repository
administrator must protect `main`. The checked-in
[branch-protection payload](../.github/branch-protection/main.json) specifies:

- Pull request required; at least one approval and required code-owner review.
- Dismiss stale approvals, require approval after the last push, and resolve conversations.
- Require the **Community rule validation** status check and an up-to-date branch.
- Enforce for administrators; disallow force pushes and branch deletion.

In **Settings → Branches → Add branch protection rule**, target `main` and enable
those options. The payload can alternatively be applied with the authenticated
GitHub REST `PUT /repos/nextgridit-team/Aegis-WAF/branches/main/protection` endpoint.
Review/preserve any existing protection settings before replacing them.

`CODEOWNERS` names `@sparksbenjamin` for the community files and review/validation
controls. The owner must have write access; replace this with a maintained team
as the project grows. A PR author cannot supply their own required approval.
Keep a second eligible maintainer for rules authored by the owner. Verify the
protected state in GitHub after applying it. Until it is enabled, trusted users
with direct push permissions can bypass this documented workflow.

## Design references

This workflow adapts the open-submission, focused-PR, validation and moderator
review practices in the [Nuclei contribution guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/CONTRIBUTING.md)
and [template review guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/TEMPLATE-REVIEW-GUIDE.md).
Their templates scan targets; Aegis rules inspect proxied requests, so the test
inputs and compatibility review differ. GitHub documents [required branch reviews
and checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).
