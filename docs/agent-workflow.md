# Contributor workflow

This page describes how work moves through this repository: how an issue becomes a pull request, how
reviews are posted, what happens when changes are requested, and what the labels mean. The same path
applies to every change regardless of who or what wrote it — much of the day-to-day maintenance is
automated, it is supervised by the maintainer, and all of it is published under the maintainer's
account. See [CONTRIBUTING](../CONTRIBUTING.md) for community rule submissions.

## Agents: read the summary first

An agent connected over MCP starts with `list_management_operations`, then `list_applications` and `list_policies`, which return compact summaries by default; `get_policy` reads one complete policy by id and `{"detail":"full"}` returns a complete list when needed. Discovery lists the routes visible to the key's scopes together with its boundary and each route's restriction tags, because scope visibility alone does not make an operation executable; a key with an application scope discovers its applications, policies and rules with the list tools and names an in-scope `site_id` for per-application evidence, while a policy shared beyond its scope is refused. Read one operation's payload with `get_management_contract` and its `operation` pattern instead of loading the whole contract. For an application's API contract, `get_api_contract_inventory`, `get_api_contract_violations` and `list_undeclared_endpoints` return compact bounded reads of the inventory summary, top violations by endpoint and undeclared endpoints; importing a contract and changing enforcement still go through `simulate_rule_impact` and the exact `management_operation` with its receipt. For traffic, start with `get_attack_summary` (Evidence permission): one bounded call returns the status, the grouped incidents, where they came from and whether anything from the same addresses got through. To catch up after a pause, `get_changes` (Read permission) returns what changed since the previous cursor — configuration edits with actor and object, new alerts, rule and feed updates, and certificate or geolocation state changes — in time order, with the next cursor. Open single requests with `list_access_logs` or `get_request_details` only after that, using the same filters. The bundled agent skill says the same; see [External agents through MCP](agent-access.md).

## From issue to pull request

```mermaid
flowchart LR
  S[Review-pass issue<br/>status:triage] --> T{Maintainer<br/>triage}
  T -- promote --> A[Issue<br/>status:ready]
  T -- close or needs-owner --> Z[Closed or<br/>owner decision]
  A --> B[Claim<br/>status:in-progress]
  B --> C[Draft PR<br/>Closes #N]
  C --> D[Work + local gate]
  D --> E[Ready for review<br/>status:in-review]
  E --> F{Review}
  F -- CHANGES REQUESTED --> D
  F -- APPROVE --> G{CI green and<br/>up to date?}
  G -- yes --> H[Squash merge<br/>issue closes]
  G -- no --> D
```

1. **Issue.** All work starts as a GitHub issue with a problem statement and acceptance criteria.
   Gaps found in reviews are filed as issues first. Issues ready for work carry `status:ready`.
2. **Triage.** Findings from review passes start as `status:triage`. The maintainer checks the
   evidence behind each finding, then promotes the issue to `status:ready`, closes it, or marks
   it `needs-owner`. New features, changes to defaults, new dependencies and parity features with
   other WAFs always need an owner decision.
   A feature request must also fit [what Aegis is](../CONTRIBUTING.md#scope). When
   it does not, say why in a comment and mark it `needs-owner`; only the owner declines a feature.
3. **Claim.** The person picking the work comments "Work started" with a short plan; the issue gets
   `status:in-progress` while it is being worked on. One issue at a time per change.
4. **Pull request.** Branch from `main` and open a **draft** pull request early. The body says
   `Closes #<issue>` and follows the
   [pull request template](../.github/pull_request_template.md): what changed and why, the acceptance
   checklist from the issue, verification, and risk and rollback.
   A multi-stage issue worked one PR per stage does not close the issue early: each stage's body
   opens with `Part of #<issue>` and says which stage it is. The `links-issue` check still requires a
   closing keyword in the body, so a stage PR carries it code-quoted — `` `Closes #<issue>` `` — which
   the check's body scan finds while GitHub's closing-reference parser deliberately does not resolve
   keywords inside code spans; the issue closes only at the final stage's PR.
5. **Work.** Tests come with the change. Before leaving draft, run the full local gate (gofmt,
   `go vet`, race-enabled tests, the disposable-PostgreSQL integration suite and its complete
   matrix and large-input tests without the race detector, plus the dashboard build or the rule-feed check
   when those areas change) and paste the summary into the PR. See the
   [development guide](development.md).
6. **Review.** A reviewer who did not write the change reviews it against the issue's acceptance
   criteria and reruns the gate, then posts a verdict comment (below). Requested changes go back to
   the author on the same branch.
7. **Merge.** The maintainer squash-merges only when all of these hold:
   - the PR closes an issue, and is out of draft;
   - the latest verdict is APPROVE, from a reviewer other than the author, for the current head
     commit. The only later commits allowed are GitHub's own conflict-free "update branch" merges;
   - every CI check has passed and the branch is up to date with `main`;
   - if the PR touches paths owned in [CODEOWNERS](../.github/CODEOWNERS) (community rules, feed
     publication, `.github/`, contribution policy), the maintainer has added the `owner-approved`
     label.

   The merge closes the issue and deletes the branch.

## Documentation-only changes

A pull request or merge-queue group whose changed files are all documentation skips the code,
database, browser and image checks, which GitHub counts as passed, and runs a light check instead:
relative links, heading anchors and picture links exist, and the changelog fragments are valid.
Documentation is `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` and plain Markdown, text, image
or JSON files under `changelog.d/` and `docs/`, except `docs/management-api/**`, `docs/glossary.md`
and `skills/**`, which ship inside the product and always get the full checks. A rename counts under
both its old and its new path; code files inside `docs/`, symbolic links, executable files and
anything else count as code. Any mixed change, an unreadable file list or a failed decision runs
every check, and the merge queue decides for the whole group. `scripts/doc-only.py` holds the rule.
Every check but the image build and the complete browser suite runs once per pull request commit and
once per merge-queue entry; the image build runs once per merge-queue entry, and a pull request
reports it as skipped. A documentation-only merge to `main` does not rebuild `latest` unless the
published image was built before the last code change. Release tags, the nightly build and manual runs
always run in full.

## Complete browser suite before merge

The complete browser suite (`tests/acme-browser.py`) runs once, in the merge queue, on the merged
result. A change runs it when it touches any file under `web/`, or `tests/browser.cjs`, or
`tests/acme-browser.py`; `scripts/browser-scope.py` holds the rule and the merge-queue workflow runs
its copy from the base commit. Other changes and pull requests report the `Complete browser suite`
job as skipped, which GitHub counts as passed. A failed or cancelled run does not pass, and an
unreadable file list or classification failure runs the suite instead of skipping it. The nightly
browser workflow stays scheduled and on demand.

The check is wired but is not a required check yet: the owner adds `Complete browser suite` to the
merge queue's required checks after this change lands. The workflow must land first, because a
required check that never reports blocks the queue; until the ruleset lists it, a failed or
cancelled run does not block a merge.

## Tests the merge queue already passed

The merge queue tests the commit that lands on the default branch, so a push to `main` does not
run the `PostgreSQL integration and race checks` and `Complete matrix tests without race` suites
again when a run of the **PR integration** workflow started by `merge_group` passed that exact
commit. The `PostgreSQL integration and race checks` and `Complete matrix tests without race`
checks each run their tests in side-by-side parts and pass only when every part passed; a part
that failed, was skipped or was cancelled fails the check.
Each suite is decided on its own: a job that is skipped, cancelled, missing or unfinished
is not passed, and an answer that cannot be read or is unclear runs the suite in the build again.
Releases, the nightly build and manual runs always run every check. The run summary names the
merge-queue run each skipped suite relies on.

## Review verdicts and the rework loop

Reviews are posted as PR comments that begin **Review: APPROVE** or **Review: CHANGES REQUESTED** and
name the exact head commit they apply to. Findings carry their severity, the file and line, and a
suggested fix, so the author can act on them directly. A maintainer can override any verdict.

On **Review: CHANGES REQUESTED** the PR goes back to its author with the findings. The author fixes
them on the same branch (never a new PR), replies to each finding with what changed, pushes, reruns
the full gate, updates the PR's Verification section, and moves the PR back to `status:in-review` for
a re-review — the re-review checks the delta. An item that fails three review rounds stops and is
handed to the maintainer.

## Continuous review

Beyond issue-driven work, the project is reviewed continuously, one angle per pass: detection,
false positives, AI operator experience, self-security, competitive positioning, onboarding and
code health. Findings from those passes enter the pipeline above at `status:triage`, with the
evidence attached.

Continuous-review findings feed the [Scorecard](https://github.com/nextgridit-team/Aegis-WAF/issues/108),
the pinned issue that tracks how Aegis measures against established WAFs; an issue meant to move a
Scorecard metric carries the matching `metric:*` label. A review pass that turns up a security
problem which would hurt current users is not filed as a public issue: it is reported privately as
[SECURITY.md](../SECURITY.md) describes, so a fix can ship before the finding becomes public.

## Labels

| Label                      | Meaning                                                                     |
| -------------------------- | --------------------------------------------------------------------------- |
| `status:triage`            | Filed from a review pass; the maintainer checks the evidence before it becomes ready |
| `status:ready`             | Triaged, with acceptance criteria; free to claim                            |
| `status:in-progress`       | Someone is working on it                                                    |
| `status:in-review`         | The PR is out of draft and waiting for a review                             |
| `status:changes-requested` | The latest review asked for changes                                         |
| `status:approved`          | The latest review approved; waiting for CI or an up-to-date branch          |
| `rework`                   | A review sent the PR back, or it conflicts with `main`                      |
| `priority:top`             | Taken before other ready issues                                             |
| `needs-owner`              | A decision only the maintainer can make (policy, ADR-level design, release) |
| `owner-approved`           | Maintainer sign-off on a CODEOWNERS path; added only by the maintainer       |
| `agent-swarm`              | The issue or PR is carried out by the repository's automated agents         |
| `source:scout`             | Found by a continuous review pass                                           |
| `scorecard`                | Tracks the measured quality Scorecard                                       |
| `harness`                  | Measurement harness that unlocks a Scorecard metric                         |
| `metric:*`                 | Names the metric an issue moves (for example `metric:detection`)            |

## Working rules

- No direct pushes to `main`. Work happens on short-lived branches, and only the maintainer merges.
- No releases, tags or published images. [Releases](updating.md) remain a maintainer action.
- No changes to repository settings or branch protection, and no decisions about security policy.
- Fixtures use synthetic data and reserved names only (`example.com`, documentation IP ranges). Do
  not scan or contact live targets, and never handle real credentials.
- Tests are never weakened or deleted to make a change pass.
