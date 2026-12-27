# Updating Coraza and the bundled OWASP CRS

New Coraza and OWASP CRS releases should reach Aegis quickly without making
protection worse. This guide describes the update path for both the engine and
the bundled rule set.

## Daily check for new stable releases

Check once a day for a new stable (non-prerelease) release of either dependency:

- Coraza: <https://github.com/corazawaf/coraza/releases>
- OWASP CRS: <https://github.com/coreruleset/coreruleset/releases>

The public GitHub API answers the latest stable tag for each project with
read-only access:

```sh
gh api repos/corazawaf/coraza/releases/latest --jq .tag_name
gh api repos/coreruleset/coreruleset/releases/latest --jq .tag_name
```

Compare those tags with the pinned versions in `go.mod` (`github.com/corazawaf/coraza/v3`,
`github.com/corazawaf/coraza-coreruleset/crs/v4` and its `crs/tests/v4` test module) and with
the bundled CRS version in `docs/managed-signatures.md`. Ignore draft and prerelease tags.

**Security releases first.** When a release names a security fix or an advisory in the engine
or the rule set, prepare and land that update before other updates. The same comparison and
review rules below apply; the security update simply goes first.

## One pull request per release

Open one pull request per stable release. It carries the version bump, the code, test and
documentation adjustments the release needs, and the comparison result. Keep the update
separate from other work.

1. Bump the module in `go.mod` and `go.sum`, update the bundled CRS version where it is named
   in the docs, and update tests, exceptions, curated selections and preset references whose
   rule numbers or shapes changed. `TestRuleNumbersExistInBundledSet` fails when product code
   names a CRS rule number absent from the bundled set.
2. Do not change the legit corpus or the held-out cases in an update pull request. The
   comparison rejects two versions whose battery files differ; record any new case in its own
   change.
3. From a clean checkout at the commit after the update, run the comparison:

   ```sh
   python3 tests/compare-protection.py --before origin/main --after HEAD --out /tmp/protection
   ```

   The command extracts both git versions, runs the bundled-set rule number test in each,
   builds one application image per version, runs `tests/efficacy.py --variations` against
   each isolated stack sequentially, and writes `protection-comparison.md` (the table and
   detail tables for the pull request), `protection-comparison.json` (the machine-readable
   comparison with every case) and both sides' full efficacy reports
   (`before-efficacy-report.json` and `after-efficacy-report.json`) to the output directory.
   A dirty working tree or an `--after` that is not the checked-out commit is refused.
4. Paste the generated Markdown section into the pull request description or a comment, and
   keep the JSON result with the run record. Do not commit the report files.

## What the comparison checks

The command compares the two versions case by case:

- **Attacks blocked, attack tool** — the GoTestWAF true-positive cases and their per-case
  counts.
- **Held-out examples** — every attack and benign look-alike in `tests/efficacy/heldout/`.
- **Harmless probes** — GoTestWAF's own true-negative probe payloads.
- **Normal requests** — every request in the legit corpus.
- **Generated value variations** — recorded attack values replayed in query, form, JSON and
  Base64 forms, and commands from those values with prefixes, separators and options, with the
  baseline policy's detection pack mounted as in the default policy. Every variation is
  compared individually; a variation the old set blocked and the new one does not is listed.
- **Inspection completeness and controls** — both runs must record complete inspection for
  every value and pass the harmless control values. An incomplete inspection, a blocked
  control value or a missing detection pack is not a pass.
- **Rule numbers (#714)** — the bundled-set rule number test runs in both trees.

The result is **pass** only when no attack that was blocked before gets through, no normal
request that passed before is blocked, no case is unresolved, failed or missing, no
generated variation blocked before is not blocked after, inspection is complete with the
controls passing, and the rule number check passes in both trees. Exit status is `0` for a
pass, `1` for a failed comparison and `2` for a setup error.

## Merging the update

The pull request merges without a person only if the comparison passes, and it still needs
the normal review and every required check described in
[the contributor workflow](agent-workflow.md#from-issue-to-pull-request).

- A failed comparison, an unresolved or missing case, or any generated variation the old set
  blocked and the new one does not stops the automatic merge until it is fixed or explicitly
  accepted by a person on the pull request.
- The comparison runs locally with the checkout's existing tools. No new workflow permission
  and no new secret are needed: repository checks keep their read-only permissions and the
  daily check reads public release data only.
