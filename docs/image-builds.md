# Published application image

GitHub Actions builds and tests the single application image on every merge-queue entry and every
push to main whose changed files include something other than documentation, nightly
at 07:17 UTC, and through Actions > Build and publish application image > Run
workflow. A pull request reports the `pr-image` check as skipped: the image build and its runtime
checks run once, on the merged result in the merge queue, so a pull request does not wait for
them. A documentation-only change skips the image build
([documentation-only changes](agent-workflow.md#documentation-only-changes)); a push to main whose
diff is documentation only also skips it unless the published image was built before the last code
change. The job runs formatting/vet, PostgreSQL race tests, the complete
matrix and large-input tests without the race detector, the dashboard build and
dependency audit, then verifies the exact image with the container smoke suite,
including direct HTTPS management, before publishing. The race tests run through
`tests/race_tests.py`: the `PostgreSQL integration and race checks` pull-request
and merge-queue check runs them in parallel parts under one final check, this
job runs the four parts in order with the same 15-minute part timeout, and the
local full gate's `tests/go-integration.py` run keeps the same suite. The `Complete matrix
tests without race` check runs the matrix tests in parallel parts under its own
final check.

On a push to `main` without a release tag the build does not repeat those two
test suites when the merge queue already passed them for the exact same commit:
a run of the **PR integration** workflow started by `merge_group`, with this
commit as its head, whose job for that suite ended with success. Each of the
two is decided on its own; a skipped, cancelled, missing, unfinished or
unreadable answer runs the suite again, and an incomplete run list or job list
counts as unreadable. Releases, the nightly build and manual runs always run
every check. The run summary records for each suite whether it ran in this
build or was already passed, with the merge-queue run it relies on.

Image: `ghcr.io/nextgridit-team/aegis-waf:latest`. `latest` follows main: it is
published for every merged change whose build passes, and the nightly rebuild
also refreshes the base image. Each run also publishes a unique
`sha-<commit>-<run-id>-<attempt>` tag. The commit alone is insufficient as an
immutable build identifier because base images can change. The workflow
refreshes base images and uses official actions pinned to immutable commits.
There is no `edge` tag. The `stable` tag is published by final releases only:
see [Version tags and signed releases](#version-tags-and-signed-releases).

Every tag is one OCI image index covering `linux/amd64` and `linux/arm64`. The
ARM image builds in its own job, in parallel with the amd64 build and its
checks: the dashboard and Go stages run on the builder platform and the ARM
binary is cross-compiled, so only the small final stage runs under emulation.
The merge queue builds the `linux/arm64` variant natively and runs the same ARM
checks before a change enters main; on main and release builds the ARM variant
is started with PostgreSQL on an ARM runner and checked for health, sign-in, a
proxied request and a blocked attack, and the attack regression suite runs
there. Publishing waits for the amd64 and ARM checks and a failure stops
publishing; ARM builds and checks never run on pull requests. The same tag and
installation steps work on 64-bit ARM hosts (Raspberry Pi 4 and 5 with a
64-bit system, and Macs with Apple silicon through Docker), which is
experimental until #708 has measured it on a Raspberry Pi.

## Tag choices

| Tag | What you get |
| --- | --- |
| `stable` | The newest finished release. It changes when a final release is published, not for release candidates. The tag for most people. |
| `latest` | Every change on main as soon as it is merged and its build has passed. Newest features and fixes, and things can change between two updates. Choose it to follow development. |
| A version tag, such as `v1.0.0` | Changes only when you choose another version. Choose a version to stay put. Version tags start with `v1.0.0`. |
| A pinned digest | The strictest form of a version: the exact image, fixed until you change it. |

`compose.yaml` uses `latest` when `AEGIS_IMAGE` is not set. To choose another tag, set `AEGIS_IMAGE` in `.env` in the deployment directory:

```dotenv
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:stable
```

Check the [releases](https://github.com/nextgridit-team/Aegis-WAF/releases) for what is published.

## Version tags and signed releases

Pushing a `v<major>.<minor>.<patch>` tag runs the same formatting, race and
browser gates through the **Tagged release** workflow and publishes the image
with that version tag in addition to the immutable build tag. A version tag is
the steady choice for production deployments: it changes only when you choose
another version, and its digest is the strictest form of that choice. A release
run never moves `latest`: only builds of main (merge, nightly and manual) publish
it, so `latest` follows main, is rebuilt every night and is not a version. The
release notes state the database schema version, the sealed recovery-cache
format and the required upgrade order, and link [updates](updating.md).

Every final release also points the `stable` tag at the same multi-platform
image, in the same publish step and without a rebuild. `stable` therefore always
names the newest final release: a release candidate never moves it, and neither
does a patch for an older version when a newer final release already exists.

A named release is one commit. A tag push is the only way to start the release
workflow: it resolves the tag once, refuses anything that is not a
`v<major>.<minor>.<patch>` tag (or a release candidate tag, below) naming the
checked-out commit, and then hands that commit to every later job. Before
pushing the tag, run the real-agent AI-operator trial against the candidate
digest as described in the [release gate rehearsal](operator-verification.md)
(section 8); a task that fails, or that passed in the previous release and no
longer succeeds, stops the release. The image is
built from the tag commit rather than from the ref that triggered the run, the
packaged rules and the signed descriptor are checked out at the same commit, and
the `release/vX.Y.Z` branch is created at it, so the image, the rule package, the
descriptor and the branch cannot come from different revisions. The workflow
also refuses a release tag that arrives without its commit, and a release run
publishes with the tag-bound cosign identity only. Re-running a release means
re-running its tag; there is no manual-dispatch release path, because a dispatch
identity names a branch rather than the tag. Build suffixes and suffixes other
than `-rc<N>` are not release tags. The release job re-reads the tag from the
remote right before it creates the GitHub release and refuses to publish if the
tag no longer names the resolved commit. GitHub Actions runs the workflow file
from the tagged commit itself, so push the tag on a commit that already
contains the current release workflow; a tag on an older commit publishes
through the release workflow as it stood then.

### Release candidates

A tag of the form `v<major>.<minor>.<patch>-rc<N>`, for example `v1.0.0-rc1`, is
a release candidate. `N` is a whole number from 1 with no leading zeros. Every
other suffix is refused: `-rc`, `-rc0`, `-rc01`, `-RC1`, `-rc.1`, `-rc1.2`,
`-beta1`, `-rc1+build`, `+build`, and a trailing newline.

`scripts/release-manifest.py resolve` decides once whether the pushed tag is a
candidate and writes `prerelease=true|false` as a job output. Every later job and
step reads that one output; none decides the kind again from the text of the
tag. A run whose release kind is missing or anything other than exactly `true`
or `false` stops before it publishes, and `image.yml` refuses a release tag
that arrives without its kind. `release-evidence.json` records the kind.

A candidate runs everything a final release runs — the full gate stack, the
image build, signing, cosign and feed-client verification, the evidence record
and the check that the remote tag has not moved — and differs in these ways:

- It is published as a GitHub pre-release (`gh release create` with
  `--prerelease` and `--latest=false`), and its release notes say it is a
  candidate for testing, not for production.
- It gets no `release/vX.Y.Z` branch: the descriptor branch step, including its
  deletion of an existing branch, is skipped.
- It does not assemble the changelog: `scripts/changelog.py assemble` refuses a
  `-rc` version and the fragments stay for the final release. The release notes
  say so.
- No release run moves `latest`, candidate or final: it publishes only its
  version tag and the immutable build tag. A candidate never moves `stable`;
  only the newest final release does.

The practice run therefore does not cover the changelog assembly and the
`release/` branch. A final release keeps its behaviour unchanged.

Each release publishes `release-evidence.json` alongside the other assets. It
records the tag, whether the release is a candidate, the expected source commit,
the image platforms, the signed multi-platform image digest and the SHA-256 of
every artifact, and the same record appears in the run summary, so a release
can be checked against the image and rules before the tag is adopted.

The release workflow signs with cosign keyless OIDC, so no signing key is
stored as a repository secret. The image digest, the community rule package and
the signed release descriptor are signed by the repository's GitHub Actions
identity and verified inside the workflow right after signing. Verify a
published image yourself (replace `<version>` with a published version tag;
version tags start with `v1.0.0`). Verification needs cosign 3: the release
workflow signs with cosign 3, and cosign 2.x answers `no signatures found`
for a signed image because it does not read the signature format cosign 3
writes — that message does not mean the release is unsigned:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/nextgridit-team/Aegis-WAF/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/nextgridit-team/aegis-waf:<version>
```

Release assets carry the rule package, the signed descriptor and their cosign
bundles; the [rule feed distribution guide](rule-feed-distribution.md) has the
verification commands and the feed-client trust model. Each final release also
pushes a `release/vX.Y.Z` branch containing the signed community release
descriptor, the signed package and the assembled changelog —
`scripts/changelog.py assemble` folds every `changelog.d/` fragment into a
dated `CHANGELOG.md` section below the retained `Unreleased` pointer and
removes the consumed fragments, and the workflow publishes the descriptor,
package, changelog and fragment deletions as one commit on that branch, so
merging it lands the release on main. A tag with no
fragments fails assembly unless its changelog already carries the dated section
for that version: a final release must carry at least one changelog entry. A
version already carrying its dated section is accepted only when no fragments
remain; with fragments still present, assembly refuses instead of writing a
second section. A release candidate gets no such branch and assembles no
changelog.

Publishing uses the repository's GITHUB_TOKEN with packages:write; no registry
password needs to be stored as a repository secret. GitHub creates new GHCR
packages private by default. For anonymous Compose/Dockge pulls, an organization
package administrator must change the package visibility to Public in GitHub's
package settings. A private package instead needs registry authentication on
the Docker host; do not put credentials in Compose or the image.

Compose defaults to the registry's latest tag and pulls when deploying.
In Dockge use the update/pull-and-recreate action to install a new image.
Publishing an image does not restart a running deployment. Nothing updates
itself: no updater, Docker-socket mount or extra worker container is installed.

Set `AEGIS_IMAGE` in `.env` to `stable`, a version tag (for example
`ghcr.io/nextgridit-team/aegis-waf:v1.0.0`), a unique build tag or a digest to
choose an image or roll back. Keep the current PostgreSQL data and secret files.
The optional compose.build.yaml overlay is for development source builds; it is
not required for normal deployment.

Every push to main that changes files other than documentation runs the image build and publish pipeline, including rule-only changes; a documentation-only merge leaves `latest` alone unless the published image predates the last code change. **Community rule validation** also runs for rule changes. Running installations discover accepted feed releases through scheduled or manual sync; adopting them in a policy still requires an explicit save/refresh. Changes to workflow files alone are verified by the merge-queue run.

Nightly/manual/application builds still bundle the current reviewed catalogue for offline first startup. Until such a build, an existing image contains its previous bundled snapshot and downloads newer catalogue releases after startup. Existing policy selections remain pinned; publishing a rule does not silently enable it.
