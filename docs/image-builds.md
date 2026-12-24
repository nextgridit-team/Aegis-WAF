# Published application image

GitHub Actions rebuilds the single application image when application/build inputs change on main, nightly
at 07:17 UTC, and through Actions > Build and publish application image > Run
workflow. It runs formatting/vet, PostgreSQL race tests, the dashboard build
and dependency audit, then verifies the exact image with the container smoke
suite, including direct HTTPS management, before publishing.

Image: `ghcr.io/nextgridit-team/aegis-waf:latest`. Each run also publishes a
unique `sha-<commit>-<run-id>-<attempt>` tag. The commit alone is insufficient
as an immutable nightly identifier because base images can change. The workflow
refreshes base images and uses official actions pinned to immutable commits.

## Version tags and signed releases

Pushing a `v<major>.<minor>.<patch>` tag runs the same formatting, race and
browser gates through the **Tagged release** workflow and publishes the image
with that version tag in addition to the immutable build tag. Pin a version
tag (or its digest) for production deployments; `latest` moves with every
nightly build and is not a version. The release notes state the database
schema version, the sealed recovery-cache format and the required upgrade
order, and link [updates](updating.md).

A named release is one commit. A tag push is the only way to start the release
workflow: it resolves the tag once, refuses anything that is not exactly a
`v<major>.<minor>.<patch>` tag naming the checked-out commit, and then hands that
commit to every later job. The image is built from the tag commit rather than
from the ref that triggered the run, the packaged rules and the signed
descriptor are checked out at the same commit, and the `release/vX.Y.Z` branch is
created at it, so the image, the rule package, the descriptor and the branch
cannot come from different revisions. The workflow also refuses a release tag
that arrives without its commit, and a release run publishes with the
tag-bound cosign identity only. Re-running a release means re-running its tag;
there is no manual-dispatch release path, because a dispatch identity names a
branch rather than the tag. Pre-release and build suffixes are not release tags.
The release job re-reads the tag from the remote right before it creates the
GitHub release and refuses to publish if the tag no longer names the resolved
commit. GitHub Actions runs the workflow file from the tagged commit itself, so
push the tag on a commit that already contains the current release workflow; a
tag on an older commit publishes through the release workflow as it stood then.

Each release publishes `release-evidence.json` alongside the other assets. It
records the tag, the expected source commit, the signed image digest and the
SHA-256 of every artifact, and the same record appears in the run summary, so a
candidate can be checked against the image and rules before the tag is adopted.

The release workflow signs with cosign keyless OIDC, so no signing key is
stored as a repository secret. The image digest, the community rule package and
the signed release descriptor are signed by the repository's GitHub Actions
identity and verified inside the workflow right after signing. Verify a
published image yourself:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/nextgridit-team/Aegis-WAF/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/nextgridit-team/aegis-waf:v0.1.0
```

Release assets carry the rule package, the signed descriptor and their cosign
bundles; the [rule feed distribution guide](rule-feed-distribution.md) has the
verification commands and the feed-client trust model. Each release also pushes
a `release/vX.Y.Z` branch containing the signed community release descriptor
and the assembled changelog — `scripts/changelog.py assemble` folds every
`changelog.d/` fragment into a dated `CHANGELOG.md` section and removes the
consumed fragments, all on that branch, so merging it lands the release on
main. A tag with no fragments fails assembly: a release must carry at least
one changelog entry.

Publishing uses the repository's GITHUB_TOKEN with packages:write; no registry
password needs to be stored as a repository secret. GitHub creates new GHCR
packages private by default. For anonymous Compose/Dockge pulls, an organization
package administrator must change the package visibility to Public in GitHub's
package settings. A private package instead needs registry authentication on
the Docker host; do not put credentials in Compose or the image.

Compose defaults to the registry's latest tag and pulls when deploying.
In Dockge use the update/pull-and-recreate action to install a new image.
Publishing a nightly image does not restart a running deployment. No updater,
Docker-socket mount or extra worker container is installed.

Set `AEGIS_IMAGE` to a unique build tag/digest for a rollback. Keep the current
PostgreSQL data and secret files. The optional compose.build.yaml overlay is
for development source builds; it is not required for normal deployment.

Rule-only pushes run **Community rule validation** without rebuilding or publishing an image. This includes the individual rule JSON, generated ZIP/release metadata and rule documentation. Running installations discover accepted feed releases through scheduled or manual sync; adopting them in a policy still requires an explicit save/refresh. Application/backend, dashboard, embedded skill, dependency, Docker build, license and Go embed changes trigger the image pipeline. Changes to workflow files alone can be verified with a manual run.

Nightly/manual/application builds still bundle the current reviewed catalogue for offline first startup. Until such a build, an existing image contains its previous bundled snapshot and downloads newer catalogue releases after startup. Existing policy selections remain pinned; publishing a rule does not silently enable it.
