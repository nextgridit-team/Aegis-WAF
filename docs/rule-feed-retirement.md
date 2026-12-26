# Rule retirement metadata and selection policy

> **Design proposal — not implemented.** Current catalogue selection is described in [Rule catalogues](rule-feeds.md) and [Current limitations](limitations.md).

Status: **design proposal — no behavior change, owner decision required.** Written
2026-12-08 for issue #67 (deferred from #56/PR #65). Nothing in this document is
implemented; the accompanying change adds the document and a pointer from the
documentation index only.

## Why this exists

The shipped catalogue is at exactly its per-policy selection ceiling:

```
$ python3 scripts/build-rule-feed.py --check
PASS: release 9, 100 individual rules, 133447 archive bytes
```

`rules/community/release.json` records `rule_count: 100`; the directory holds 100
rule files (93 KEV-researched rules covering 100 CVEs, the .NET/Node.js Brotli
guard, the PHP multipart guard, and five November 10 guards —
[rule feeds](rule-feeds.md)). Policies hold at most 100 effective rules
(`internal/app/rules.go:21` `maxRulesPerSite`, enforced again in
`internal/app/policy.go:199`, `:289`, `internal/app/policy_community.go:95`,
`internal/app/baseline_policy.go:99` and `internal/app/rules_api.go:62`). Because a
following policy adopts the **whole** catalogue
(`internal/app/policy_community_follow.go`, `officialCommunityRules` selects every
available catalogue row), the publisher gate refuses any release above 100 rules:

```python
per_policy_selection_cap = 100
if rule_count > per_policy_selection_cap:
    raise SystemExit(...)
```

(`scripts/build-rule-feed.py:37-44`.) The next rule added to `rules/community`
therefore fails the community build until a rule is retired. That is the
load-bearing problem. The second problem is that "retire" today means "delete the
file", and deletion is indistinguishable to a consumer from a publisher mistake.

## What the system already does

- **Withdrawals work.** A rule missing from a release is marked unavailable in
  `rule_catalog`; a following policy drops it inside the same transaction as the
  catalogue update (`applyCommunityFeed` keeps only ids still returned by
  `officialCommunityRules`). The event is audited as `policy.feed_updated`.
- **Pinned policies are frozen.** They keep their stored snapshot of a withdrawn
  rule and only change on an explicit refresh (`docs/rule-feeds.md`, "Sync and
  policy updates").
- **Capacity failures are transactional.** `checkAssignedRuleCapacity` and
  `validatePolicySpec` run inside the catalogue transaction; a release that would
  push a following policy over 100 aborts the whole sync and keeps the last-good
  catalogue and every policy revision (`followCommunityPolicies`).
- **The rule format is strict.** `feed_catalog_format.go:69`
  (`strictFeedJSON`) decodes with `DisallowUnknownFields`, and
  `feed_catalog_format.go:147` requires `schema_version == 1` per rule file.
  Adding a field to a rule is therefore a format version bump, not an optional
  extra.

## Why deletion is not retirement

1. **Protection silently narrows.** A following policy loses the rule with no
   statement of what now covers the same ground; the audit entry says "feed
   updated", not "X retired, replaced by Y".
2. **Pinned policies keep enforcing a rule the publisher no longer ships**, with
   no signal on the Rules page or in `GET /api/rule-feeds/{id}/items` that it was
   retired, why, or what replaced it.
3. **A narrow replacement is invisible.** Retiring `pack-a-rule` and adding
   `pack-b-rule` looks like one removal plus one addition even when the new rule
   covers a subset of the CVEs.
4. **The gate has no notion of "net zero".** Publishing a replacement pair at
   capacity requires deleting first, so the repository is briefly in a state where
   the catalogue is smaller than the protection it is meant to express.

## Part 1 — retirement metadata

### 1.1 Rule file format (schema version 2)

Two optional fields on the individual rule document:

```json
{
  "schema_version": 2,
  "revision": 3,
  "id": "kev-artifactory-registry-join-guard",
  "supersedes": ["kev-artifactory-registry-join-containment"],
  "pack": "…",
  "rule": { "…": "…" }
}
```

and in the retired rule, one field:

```json
{
  "schema_version": 2,
  "id": "kev-artifactory-registry-join-containment",
  "deprecated_by": "kev-artifactory-registry-join-guard"
}
```

- `deprecated_by` names the rule that should be used instead. It is a **single
  id**, not a list: a retirement must point at one successor so the consumer's
  substitution is deterministic.
- `supersedes` lists the ids this rule replaces. It is the publisher-side pairing
  of the other rule's `deprecated_by`.
- Both are optional; a rule with neither is an ordinary rule. Files remain
  schema version 1 until the first retirement ships, so the format change costs
  nothing for the current 100 rules until it is needed. A release mixes 1 and 2
  files; the client accepts both.

Rejected by design: free-text `retirement_reason`, `deprecated_at`, and
`compatibility` notes inside the machine fields. Human rationale belongs in the
rule's `limitations`/`coverage` prose and in the release note, not in a field no
consumer can act on differently.

### 1.2 Publisher gate (`scripts/build-rule-feed.py`)

The gate becomes the place retirement correctness is proven, so a consumer can
trust the metadata without re-deriving it:

1. `deprecated_by` must resolve to a rule present in the **same release**.
2. The successor must not itself be deprecated (no chains). A successor that is
   deprecated again must be collapsed by the publisher first; the gate reports the
   chain rather than letting a consumer walk it.
3. `supersedes` must be the exact inverse set: for each `a.deprecated_by == b`,
   `b.supersedes` contains `a`, and every id in `b.supersedes` names a rule in the
   release whose `deprecated_by` is `b`. Mismatch fails the gate with both ids.
4. No cycles, no self-reference, no duplicate ids across `supersedes` entries.
5. A deprecated rule may stay in the release (the recommended default) so pinned
   policies can still refresh and so the archive documents what was retired.
   Dropping the file is the existing withdrawal mechanism, used only after the
   successor has shipped for at least one release cycle.
6. **Capacity counts the selection, not the archive.** The gate applies the
   100-rule ceiling to the rules a following policy would select:
   `rule_count - retired_without_successor`, after substitution. Retirement with a
   successor is net zero and keeps the catalogue publishable at 100; retirement
   without one lowers the count. This is the change that unblocks the 101st rule.

### 1.3 Catalogue, API and dashboard

- `rule_catalog` gains the successor id and retirement state (nullable column or
  the existing metadata JSON, implementation choice — the constraint is that
  `GET /api/rule-feeds/{id}/items` returns `retired: true` and `replaced_by`).
- The Rules page marks a retired rule and names its successor, in both the
  catalogue review panel and the policy editor picker.
- the served management contract stays equal to the area files under
  `docs/management-api/` (`make management-api-check` proves it).

### 1.4 Following policies

Inside the existing catalogue transaction, for each stored feed rule whose id is
retired with a successor:

- replace the stored snapshot with the successor's current snapshot **in place**
  (same slot in the same group, same order), preserving the policy's community
  mode, `update_mode` and enabled state;
- write the policy revision and one audit event `policy.feed_rule_retired` whose
  resource carries the policy id and whose detail names the old and new ids;
- if the successor is already selected by that policy, drop the duplicate instead
  of creating two copies of the same rule.

A retired rule **without** successor keeps today's behavior (removed from
followers, `policy.feed_updated`), because there is nothing to substitute.

Note the coupling to §1.6: `policy.feed_rule_retired` is a new audit action, so
the audit action vocabulary and the alert/investigation surfaces that enumerate
actions must be checked before shipping.

### 1.5 Pinned policies

Never mutated. The retirement is visible, not applied:

- `items` reports `retired: true`, `replaced_by`;
- the policy editor flags a pinned selection whose catalogue rule is retired and
  offers the successor in the picker;
- **Refresh selected mitigation snapshots** refreshes the pinned copy of a retired
  rule only if it still exists in the release; it never swaps ids. Swapping is a
  selection change, and selection changes stay an administrator decision.

### 1.6 Format version and rollout order

Two version numbers move, in a fixed order:

- **rule `schema_version: 2`** — per-file retirement fields. Old clients reject
  unknown fields, so a release containing them fails closed on old binaries
  (catalogue unchanged, error recorded, last-good protection retained). That is
  the correct failure mode but it means the format cannot be used before the
  consumer supports it.
- **descriptor `schema_version: 4`** — declares "this release may contain
  retirement metadata". Old clients reject the descriptor outright, which is a
  cleaner, earlier failure than a per-file reject, and keeps the release
  descriptor as the compatibility contract.

The publisher gate refuses `deprecated_by`/`supersedes` in any release whose
descriptor is not schema 4, so a retirement cannot be published by accident into
a channel that cannot carry it. Rollout: ship the consumer, then bump the
descriptor, then publish the first retirement.

### 1.7 Rollback

- Reverting the binary: an older replica rejects descriptor schema 4 and keeps its
  last-good catalogue and policy snapshots; it does not partially apply.
- Reverting a release: adding a rule back and removing its `deprecated_by` is a
  normal content change; the catalogue revision increments and followers re-adopt
  inside one transaction.
- A retirement that turns out to be wrong is recovered by publishing the
  successor's fix — not by depending on the replaced rule's stored snapshot, which
  pinned policies may or may not hold.

### 1.8 Test matrix (synthetic fixtures, no network)

| Case                                                             | Expectation                                                                |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `deprecated_by` names an absent id                               | Gate fails, names both ids                                                 |
| Chain `a → b → c`                                                | Gate fails, reports the chain                                              |
| `supersedes` asymmetric with `deprecated_by`                     | Gate fails, names the pair                                                 |
| Cycle / self-reference                                           | Gate fails                                                                 |
| Release of 100 with 1 retirement + successor                     | Gate passes, selection stays 100                                           |
| Release of 101 with no retirement                                | Gate fails with the overflow count (today's message)                       |
| Release of 100 with 1 retirement, no successor (withdrawal)      | Gate passes, selection 99                                                  |
| Following policy adopts a retirement                             | Snapshot replaced in place, `policy.feed_rule_retired` audit, no duplicate |
| Following policy, successor already selected                     | Duplicate dropped, count falls by one, audited                             |
| Pinned policy                                                    | No mutation; `items` reports retirement and successor                      |
| Old client against descriptor schema 4                           | Descriptor rejected, last-good catalogue retained                          |
| Old client against a schema 2 rule file in a schema 3 descriptor | Descriptor accepted, rule rejected, sync aborts, last-good retained        |

## Part 2 — selection policy

### 2.1 Measured cost of a bigger selection

From [benchmarks](benchmarks.md) (local Linux/amd64, Ryzen 9 7950X3D, isolated
engine fixtures and a 64,000-request HTTP/1.1 fixture):

| Selection              | Rule evaluation | Gateway throughput | p50      | p99      |
| ---------------------- | --------------- | ------------------ | -------- | -------- |
| 10 rules               | 697–703 ns/op   | 13,149 req/s       | 0.984 ms | 4.194 ms |
| 100 rules              | 5.88–5.92 µs/op | 12,910 req/s       | 0.999 ms | 4.293 ms |
| 1000 rules (synthetic) | 58.3–58.4 µs/op | —                  | —        | —        |
| no rules               | —               | 13,200 req/s       | 0.987 ms | 4.174 ms |

Evaluation cost is linear at roughly 59 ns per rule; the whole catalogue costs
about 2.2% of throughput at 100 rules against no rules in that closed-loop
fixture. **The execution cost is not the binding constraint.** The binding
constraints are review burden (100 broad containment guards already disable
legitimate operations and need per-application review —
[rule feeds](rule-feeds.md)), the global `maxRulesTotal = 1000`
(`internal/app/rules.go:22`), and the semantics of "All available mitigations".

### 2.2 Option A — raise the per-policy cap

Raise `maxRulesPerSite` (and its five duplicates, plus the publisher gate) from 100
to, say, 150 or 200.

- Cost: six enforcement sites, the dashboard's picker/counter copy, the API
  contract, all benchmarks and matching documentation; `maxRulesTotal = 1000`
  stops being ~10 applications at full selection and becomes ~5 at 200.
- Benefit: the catalogue can grow without any retirement discipline.
- Risk: "All available" becomes an ever-broader enforcement set applied by default
  to following policies, and the review the docs ask for grows with it. The cap is
  the only place the product bounds that blast radius.

### 2.3 Option B — curated default selection

The release descriptor carries a publisher-curated default:

```json
"selection": {
  "recommended": ["kev-...", "node-brotli-request-guard", "..."],
  "rationale": "Compatible defaults; containment guards excluded."
}
```

- Following policies adopt `recommended`, not "everything available"; the policy
  editor shows **Recommended (N)** as the default and **All available (M)** as an
  explicit choice that stays capped at 100.
- The publisher gate applies the 100 ceiling to `len(recommended)`.
- The catalogue can then exceed 100 for browsing and pinning without breaking any
  following policy.
- Cost: changes what the shipped **Baseline protection** policy means ("enables
  every shipped community mitigation" becomes "enables the recommended set"), so
  the baseline upgrade path needs an explicit migration; the curated set becomes a
  security judgement the project owns and must review per release.
- Benefit: the default protection becomes a reviewed, intentional set instead of
  "whatever shipped this week", and the review burden moves from every operator to
  one curation review.

### 2.4 Option C — retirement metadata plus a curated default, cap unchanged

Part 1 (retirement) plus Option B, keeping 100 as the per-policy ceiling.

### 2.5 Comparison

|                                          | A: raise cap | B: curated default                      | C: retirement + curated |
| ---------------------------------------- | ------------ | --------------------------------------- | ----------------------- |
| Unblocks the 101st rule                  | Yes          | Yes                                     | Yes                     |
| Bounds what a following policy adopts    | No           | Yes                                     | Yes                     |
| Tells consumers what replaced a rule     | No           | No                                      | Yes                     |
| Publisher can prove net-zero at capacity | No           | Partly                                  | Yes                     |
| Changes existing baseline semantics      | No           | Yes                                     | Yes                     |
| Sites/docs/benchmarks touched            | Many         | Policy editor, baseline migration, docs | Both                    |
| Engine cost                              | ~+1% at 150  | none                                    | none                    |

## Recommendation

Option **C**, shipped in three independently reviewable steps:

1. Retirement metadata: rule schema 2, descriptor schema 4, publisher gate,
   catalogue/API fields, following substitution, pinned visibility, audit action,
   regression fixtures from §1.8.
2. Curated default selection in the descriptor plus the policy editor's
   Recommended/All split and the baseline migration.
3. The first real retirement, which is a content decision (below).

Rationale: the measured cost of more rules is small, but the cap is a
review-quality bound, not a performance bound. Retirement metadata fixes the
actual defect — the catalogue cannot express "this rule is replaced" — and makes
net-zero publishing provable. A curated default then keeps the automatic path
meaningful at any catalogue size. Raising the cap alone removes the gate without
answering either question.

## Immediate unblock for the 101st rule

Until step 1 ships, the only ways to publish a 101st rule are:

- delete a rule file (today's withdrawal): followers lose it silently, pinned
  policies keep enforcing it with no signal; or
- raise the gate constant and the five enforcement sites (Option A), which is the
  behaviour change this design argues against making piecemeal.

Neither is a retirement, which is why this design exists. The alternative is to
hold the 101st rule until the metadata ships — the shipped catalogue is not
degrading by staying at 100.

## Out of scope

`scripts/build-rule-feed.py` carries 7 pre-existing script-standards structural
findings (module-level state, minimal `argparse`, unannotated `archive_matches`).
The gate work in §1.2 will land inside those functions; the refactor that clears
the findings is a separate release-tooling change and is deliberately not folded
in here.

## Facts verified for this document

- `python3 scripts/build-rule-feed.py --check` → `PASS: release 9, 100 individual
rules, 133447 archive bytes`; `rules/community/release.json` records
  `sha256: dbae927c06b37d69d85762fd66d0d7a380111b43539ac4e11842ba675722ae55`.
- Per-policy ceiling sites: `internal/app/rules.go:21`, `policy.go:199`, `:289`,
  `policy_community.go:95`, `baseline_policy.go:99`, `rules_api.go:62`,
  `scripts/build-rule-feed.py:37-44`.
- Global ceiling: `internal/app/rules.go:22` (`maxRulesTotal = 1000`); per-source
  and workspace feed caps: `RULE_FEED_SOURCE_LIMIT`, `COMMUNITY_RULE_BUDGET`
  ([deployment](deployment.md)).
- Strict decoding and the rule `schema_version == 1` check:
  `internal/app/feed_catalog_format.go:69`, `:147`.
- Following substitution and withdrawal: `internal/app/policy_community_follow.go`
  (`officialCommunityRules`, `followedCommunityRules`, `applyCommunityFeed`,
  `followCommunityPolicies`).
- Benchmarks: [benchmarks.md](benchmarks.md), engine and HTTP fixture tables.
- No container build, deployment, feed sync or network access was used to produce
  this document; all counts come from the repository.

## Decisions requested

1. Adopt Part 1 as specified (rule schema 2, descriptor schema 4, net-zero
   publisher gate, following substitution with `policy.feed_rule_retired`, pinned
   visibility) — or drop a piece (for example chains, or keeping deprecated files
   in the release).
2. Choose the selection policy: A (raise the cap), B (curated default), or C
   (both, cap unchanged). The recommendation is C.
3. Name the content decision for the first retirement: which shipped rule is
   replaced, by what, and whether it stays in the release for one cycle. This is a
   coverage/compatibility judgement, not a code change.
