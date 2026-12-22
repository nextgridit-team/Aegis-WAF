# Agent-assisted development workflow

Most maintenance work on Aegis is done by a small team of AI coding agents, coordinated and
supervised by the maintainer. This page describes how that work flows through the repository so that
every change stays visible: it starts as an issue, lands as a pull request, is reviewed in the open and
is merged only after review and CI pass. Human contributors follow the same path. See
[CONTRIBUTING](../CONTRIBUTING.md) for community rule submissions.

## Roles

| Lane           | Role                                                                                                                                                                                                 |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `waf-lead`     | Triages issues, writes the brief for each piece of work, assigns lanes, merges approved PRs                                                                                                          |
| `waf-build*`   | Builders: take one issue at a time and open the pull request that resolves it                                                                                                                        |
| `waf-review*`  | Reviewers: review pull requests they did not write and post a verdict on the PR                                                                                                                      |
| `waf-scout`    | Reviews the project continuously, one angle per pass (detection, false positives, AI operator, self-security, competitive, onboarding, code health); files evidence-backed issues and writes no code |
| `waf-accuracy` | Measurement lane: the attack side of the accuracy program (blocked attacks on the efficacy stack)                                                                                                    |
| `waf-fp`       | Measurement lane: the precision side of the accuracy program (false positives on the legitimate corpus)                                                                                              |
| `waf-docs`     | Documentation lane: keeps the README and `docs/` true to what `main` ships                                                                                                                           |

Builders and reviewers run on different models, so no change is checked only by the model that wrote it.
Each PR names its author lane, and each review names its reviewer lane and model. The maintainer can
override any verdict.

Scout passes feed the [Scorecard](https://github.com/nextgridit-team/Aegis-WAF/issues/108), the pinned
issue that tracks how Aegis measures against established WAFs; an issue meant to move a Scorecard metric
carries the matching `metric:*` label. A scout pass that turns up a security problem which would hurt
current users is not filed as a public issue: it is reported privately as [SECURITY.md](../SECURITY.md)
describes, so a fix can ship before the finding becomes public.

## The pipeline

```mermaid
flowchart LR
  S[Scout issue<br/>status:triage] --> T{waf-lead<br/>triage}
  T -- promote --> A[Issue<br/>status:ready]
  T -- close or needs-owner --> Z[Closed or<br/>owner decision]
  A --> B[Claim<br/>status:in-progress]
  B --> C[Draft PR<br/>Closes #N]
  C --> D[Work + local gate]
  D --> E[Ready for review<br/>status:in-review]
  E --> F{Swarm review}
  F -- CHANGES REQUESTED --> D
  F -- APPROVE --> G{CI green and<br/>up to date?}
  G -- yes --> H[Squash merge<br/>issue closes]
  G -- no --> D
```

1. **List.** All work is a GitHub issue with a problem statement and acceptance criteria. Gaps found in
   reviews or product reviews are filed as issues first. Issues ready for work carry `status:ready`.
2. **Triage.** Issues from the scout lane start as `status:triage`. `waf-lead` checks the evidence behind
   each finding, then promotes the issue to `status:ready`, closes it, or marks it `needs-owner`. New
   features, changes to defaults, new dependencies and parity features with other WAFs always need an
   owner decision.
3. **Claim.** When a builder takes an issue, the issue gets `status:in-progress` and a comment naming the lane.
4. **Pull request.** The builder branches `swarm/<issue>-<slug>` from `main` and opens a **draft** PR early.
   The body says `Closes #<issue>`, names the author lane and follows the
   [pull request template](../.github/pull_request_template.md).
   A multi-stage issue worked one PR per stage does not close the issue early: each stage's body
   opens with `Part of #<issue>` and says which stage it is. The `links-issue` check still requires a
   closing keyword in the body, so a stage PR carries it code-quoted — `` `Closes #<issue>` `` — which
   the check's body scan finds while GitHub's closing-reference parser deliberately does not resolve
   keywords inside code spans; the issue closes only at the final stage's PR.
5. **Work.** Tests come with the change. Before leaving draft, the builder runs the full local gate (gofmt,
   `go vet`, race-enabled tests, the disposable-PostgreSQL integration suite, plus the dashboard build or the
   rule-feed check when those areas change) and pastes the summary into the PR.
6. **Review.** A different lane reviews the PR against the issue's acceptance criteria and reruns the gate.
   It posts a review comment that begins **`Swarm review: APPROVE`** or **`Swarm review: CHANGES REQUESTED`**
   and names the exact head commit it reviewed. Requested changes go back to the author lane. An item
   that fails three review rounds stops and is handed to the maintainer.
7. **Merge.** `waf-lead` squash-merges only when all of these hold:
   - the PR closes an issue, and is out of draft;
   - the latest swarm verdict is APPROVE, from a lane other than the author, for the current head commit.
     The only later commits allowed are GitHub's own conflict-free "update branch" merges;
   - every CI check has passed and the branch is up to date with `main`;
   - if the PR touches paths owned in [CODEOWNERS](../.github/CODEOWNERS) (community rules, feed
     publication, `.github/`, contribution policy), the maintainer has added the `owner-approved` label.

   The merge closes the issue and deletes the branch.

## Labels

| Label                      | Meaning                                                                     |
| -------------------------- | --------------------------------------------------------------------------- |
| `status:triage`            | Filed by the scout; `waf-lead` checks the evidence before it becomes ready  |
| `status:ready`             | Triaged, with acceptance criteria; free to claim                            |
| `status:in-progress`       | A builder lane is working on it                                             |
| `status:in-review`         | The PR is out of draft and waiting for a swarm review                       |
| `status:changes-requested` | The latest review asked for changes                                         |
| `status:approved`          | The latest review approved; waiting for CI or an up-to-date branch          |
| `needs-owner`              | A decision only the maintainer can make (policy, ADR-level design, release) |
| `owner-approved`           | Maintainer sign-off on a CODEOWNERS path; added only by the maintainer      |
| `agent-swarm`              | The issue or PR is handled by the agent lanes                               |
| `source:scout`             | Found by the `waf-scout` review lane                                        |
| `scorecard`                | Tracks the measured quality Scorecard                                       |
| `harness`                  | Measurement harness that unlocks a Scorecard metric                         |
| `metric:*`                 | Names the metric an issue moves (for example `metric:detection`)            |

## Limits the agents work under

- No direct pushes to `main`. Lanes push only `swarm/*` branches, and only `waf-lead` merges.
- No releases, tags or published images. [Releases](updating.md) remain a maintainer action.
- No changes to repository settings or branch protection, and no decisions about security policy.
- Fixtures use synthetic data and reserved names only (`example.com`, documentation IP ranges). Agents do
  not scan or contact live targets and never handle real credentials.
- Tests are never weakened or deleted to make a change pass.
