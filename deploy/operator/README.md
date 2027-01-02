# Aegis WAF Operator

A Helm-based Operator for OKD, OpenShift and Kubernetes. It installs Aegis WAF
with PostgreSQL from the chart in [`deploy/helm/aegis-waf`](../helm/aegis-waf),
so there is one description of the installation; the Operator maps one
`AegisWAF` resource onto the chart's values and writes a short status.

The guide is [docs/operator.md](../../docs/operator.md). Start there for
installing, the settings, the rights and the upgrade path.

## Layout

| Path | Purpose |
| --- | --- |
| `api/v1alpha1` | The `AegisWAF` resource types, defaults and validation messages |
| `internal/controller` | The reconciler: values mapping, platform detection, Helm release, status |
| `config` | The Operator's own manifests and the kustomize base of the bundle |
| `bundle` | The generated OLM bundle (CSV, CRD, metadata) and its Dockerfile |
| `submission` | The ready-to-copy package and pull-request text for the public catalogs |

The Operator image copies the chart from `deploy/helm/aegis-waf` when it is
built from the repository root (`deploy/operator/Dockerfile`); the operator
folder holds no copy of the chart.

## Build and test

```sh
cd deploy/operator
go test ./...
make manifests          # regenerate deepcopy code and the CRD from the API types
make bundle             # regenerate bundle/ from config/manifests
make validate           # operator-sdk bundle validate ./bundle
docker build -f deploy/operator/Dockerfile -t ghcr.io/nextgridit-team/aegis-waf-operator:dev ../..
```

The operator-sdk and controller-gen versions are pinned in the `Makefile`.

## Applying the package outside OLM

`kustomize build config/default` renders the CRD, the namespaced Role and the
Operator's Deployment for a plain cluster. On OKD, OpenShift and Kubernetes
with Operator Lifecycle Manager, install the bundle from a catalog instead;
the guide covers both.
