# Published application image

GitHub Actions rebuilds the single application image when application/build inputs change on main, nightly
at 07:17 UTC, and through Actions > Build and publish application image > Run
workflow. It runs formatting/vet, PostgreSQL race tests, the dashboard build
and dependency audit, then verifies the exact image with the container smoke
suite, including direct HTTPS management, before publishing.

Image: `ghcr.io/nextgridit-team/aegis-waf:latest`. `latest` follows main: it is
published for every merged change whose build passes, and the nightly rebuild
also refreshes the base image. Each run also publishes a unique
`sha-<commit>-<run-id>-<attempt>` tag. The commit alone is insufficient as an
immutable build identifier because base images can change. The workflow
refreshes base images and uses official actions pinned to immutable commits.
There is no `edge` tag.

## Tag choices

| Tag | What you get |
| --- | --- |
| `latest` | Every change on main as soon as it is merged and its build has passed. Newest features and fixes, and things can change between two updates. |
| A version tag, such as `v1.0.0` | Changes only when you choose another version. The choice for production. Version tags start with `v1.0.0`. |
| A pinned digest | The strictest form of a version: the exact image, fixed until you change it. |

`compose.yaml` uses `latest` when `AEGIS_IMAGE` is not set. For a version, set `AEGIS_IMAGE` in `.env` in the deployment directory:

```dotenv
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:v1.0.0
```

Check the [releases](https://github.com/nextgridit-team/Aegis-WAF/releases) for what is published.

## Version tags and signed releases

Pushing a `v<major>.<minor>.<patch>` tag runs the same formatting, race and
browser gates through the **Tagged release** workflow and publishes the image
with that version tag in addition to the immutable build tag. A version tag is
the steady choice for production deployments: it changes only when you choose
another version, and its digest is the strictest form of that choice. The
release notes state the database schema version, the sealed recovery-cache
format and the required upgrade order, and link [updates](updating.md).

The release workflow signs with cosign keyless OIDC, so no signing key is
stored as a repository secret. The image digest, the community rule package and
the signed release descriptor are signed by the repository's GitHub Actions
identity and verified inside the workflow right after signing. Verify a
published image yourself (replace `<version>` with a published version tag;
version tags start with `v1.0.0`):

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/nextgridit-team/Aegis-WAF/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/nextgridit-team/aegis-waf:<version>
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
Publishing an image does not restart a running deployment. Nothing updates
itself: no updater, Docker-socket mount or extra worker container is installed.

Set `AEGIS_IMAGE` in `.env` to a version tag (for example
`ghcr.io/nextgridit-team/aegis-waf:v1.0.0`), a unique build tag or a digest to
choose an image or roll back. Keep the current PostgreSQL data and secret files.
The optional compose.build.yaml overlay is for development source builds; it is
not required for normal deployment.

Rule-only pushes run **Community rule validation** without rebuilding or publishing an image. This includes the individual rule JSON, generated ZIP/release metadata and rule documentation. Running installations discover accepted feed releases through scheduled or manual sync; adopting them in a policy still requires an explicit save/refresh. Application/backend, dashboard, embedded skill, dependency, Docker build, license and Go embed changes trigger the image pipeline. Changes to workflow files alone can be verified with a manual run.

Nightly/manual/application builds still bundle the current reviewed catalogue for offline first startup. Until such a build, an existing image contains its previous bundled snapshot and downloads newer catalogue releases after startup. Existing policy selections remain pinned; publishing a rule does not silently enable it.
