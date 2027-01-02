# Catalog submission package

Nothing has been submitted. This folder is the ready-to-copy package and the
pull-request text for the two public catalogs the owner will submit it to.

- `community-operators-prod/` is the package for the OKD and OpenShift catalog:
  the layout of `redhat-openshift-ecosystem/community-operators-prod` (file-based
  catalog, `fbc.enabled: true`) with the 0.1.0 bundle, `ci.yaml` and
  `catalog-templates/basic.yaml`.
- `operatorhub-io/` is the same bundle for OperatorHub.io
  (`k8s-operatorhub/community-operators`), which uses the same `manifests/` and
  `metadata/` layout per version and its own `ci.yaml`.

The `manifests/` and `metadata/` files in both folders are byte-identical to
`deploy/operator/bundle`; the test `TestOperatorSubmissionMatchesBundle` fails
when they drift, and when the bundle is regenerated for the next version this
folder is touched in the same change.

## community-operators-prod

Copy `community-operators-prod/operators/aegis-waf-operator` into `operators/`
of a fork and open one pull request with one commit:

```sh
git checkout -b aegis-waf-operator
cp -r <this folder>/community-operators-prod/operators/aegis-waf-operator operators/
git add operators/aegis-waf-operator
git commit -s -m "Operator aegis-waf-operator (0.1.0)"
git push
```

The commit needs a sign-off line; use the GitHub no-reply address:

```
Signed-off-by: Ben Sparks <sparksbenjamin@users.noreply.github.com>
```

Pull-request title:

```
Operator aegis-waf-operator (0.1.0)
```

Pull-request body:

```text
### New operator: aegis-waf-operator 0.1.0

Aegis WAF is a reverse proxy web application firewall. Its source, guides and
issues are at https://github.com/nextgridit-team/Aegis-WAF.

This Operator installs Aegis WAF with PostgreSQL from the Helm chart that is
published for Kubernetes, OKD and OpenShift. One `AegisWAF` resource installs
the chart, its status reports when the installation is ready and where the
dashboard is reachable, and removing the resource removes the installation
while the Secret with the encryption key and the database volume are kept.
The Operator is Helm-based: the chart in the image is the only description of
the installation.

- Upstream bundle: `operators/aegis-waf-operator/0.1.0`
- Channels: `stable`
- Install modes: `OwnNamespace`, `SingleNamespace` (the Operator holds only
  namespaced rights in the project it is installed in)
- Minimum Kubernetes version: 1.27
- Operator image: `ghcr.io/nextgridit-team/aegis-waf-operator:v0.1.0` (linux/amd64
  and linux/arm64, signed with cosign)
- The Aegis WAF image is not named in the CSV: the operand picks its tag in the
  `AegisWAF` resource (`latest` by default, `stable` or a version tag such as
  `v1.0.0`), so there is no operand image to pin in the bundle metadata.
- Validation run locally on the bundle: `operator-sdk bundle validate ./bundle`,
  `operator-sdk bundle validate ./bundle --select-optional name=community`, and
  `helm lint` and `helm template` of the chart the Operator ships.

Signed-off-by: Ben Sparks <sparksbenjamin@users.noreply.github.com>
```

## OperatorHub.io

`k8s-operatorhub/community-operators` takes the same bundle. Copy
`operatorhub-io/operators/aegis-waf-operator` into `operators/` and open one
signed commit; the pull-request body is the same text with the OperatorHub.io
bundle path. Its `ci.yaml` keeps `updateGraph: replaces-mode`, so a later
version names the version it replaces in its CSV.

## After the first version is published

A later version adds its own `operators/aegis-waf-operator/<version>` folder
with the regenerated `bundle/manifests` and `bundle/metadata`,
`release-config.yaml` with `replaces: aegis-waf-operator.v0.1.0`, a new entry
in `catalog-templates/basic.yaml`, and the `replaces` field in the CSV base
(`config/manifests/bases/aegis-waf-operator.clusterserviceversion.yaml`).
