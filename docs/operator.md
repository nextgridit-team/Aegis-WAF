# Operator

A Helm-based Operator for OKD, OpenShift and Kubernetes. It installs Aegis WAF
with PostgreSQL from the same [Helm chart](helm-chart.md) and
[`deploy/helm/aegis-waf`](../deploy/helm/aegis-waf), so there is one description
of the installation. One `AegisWAF` resource installs it; its status reports
what the Operator did.

**Status: experimental.** The Operator was tested on a throwaway Kubernetes
cluster (kind) deployed with `kustomize build deploy/operator/config/default`:
created Aegis WAF, blocked an attack, updated, and removed the resource. An
installation from a test catalog with the Operator Lifecycle Manager (the
harness in [`tests/operator_olm_e2e.py`](../tests/operator_olm_e2e.py)) was not
run, and neither was a real OKD or OpenShift cluster. What only such a cluster
can show is listed under [Checks on a real OKD or OpenShift](#checks-on-a-real-okd-or-openshift).

## Install from the catalog

The package for the OKD and OpenShift catalog is in
[`deploy/operator/submission`](../deploy/operator/submission), with the
pull-request text for `community-operators-prod` and OperatorHub.io. After it
is accepted, install **Aegis WAF Operator** from the console's OperatorHub, in
its own project (the recommended install mode is *A single namespace*, the
project the Operator runs in).

Without the catalog, install the bundle from a local catalog or apply the
manifests of `kustomize build deploy/operator/config/default`, which creates
the CRD, the namespaced Role and the Operator's Deployment.

## Create Aegis WAF

```yaml
apiVersion: aegis.nextgridit.com/v1alpha1
kind: AegisWAF
metadata:
  name: aegis-waf
spec:
  image:
    tag: latest
  service:
    type: LoadBalancer
  postgres:
    enabled: true
    storage: 10Gi
```

One `AegisWAF` per namespace: the chart uses fixed names (`aegis-waf`,
`aegis-waf-db`, `db`, `aegis-waf-secrets`), so a second resource in one
namespace is refused with a status message naming the resource that owns it.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `image.tag` | `latest` | `latest` follows the newest build, `stable` the newest finished release, a version tag such as `v1.0.0` stays on that release. |
| `service.type` | `LoadBalancer` | `LoadBalancer`, `NodePort` or `ClusterIP` for the public http and https listeners. |
| `postgres.enabled` | `true` | Installs the bundled PostgreSQL. Set it to `false` with `secrets.existingSecret` to use an existing database. |
| `postgres.storage` | `10Gi` | Volume size of the bundled PostgreSQL. |
| `postgres.storageClassName` | empty | Storage class of that volume; empty uses the cluster default. |
| `secrets.existingSecret` | empty | Your own Secret with `database_url`, `encryption_key`, `bootstrap_secret` and, with the bundled PostgreSQL, `postgres_password`. |

Everything else follows the chart: pod restrictions (no root, no added
privileges, a read-only file system), the network policies, `pullPolicy:
Always` for the image, and the private management port reachable only through
`port-forward`.

The database URL has no field in the resource on purpose: a resource is
readable to everyone who may list its kind. Put it in your own Secret and name
it in `secrets.existingSecret`.

**Wrong settings** are refused before anything is installed. The CRD schema
rejects a wrong type, a wrong `service.type` and a malformed tag, size or name,
and the Operator writes the readable reason into the status, for example:
`spec.postgres.enabled is false and spec.secrets.existingSecret is empty`.

## Status

```sh
kubectl -n aegis-waf get aegiswaf aegis-waf -o wide
kubectl -n aegis-waf describe aegiswaf aegis-waf
```

The `Ready` condition carries one short message. While the pods start it says
which workload is still waiting; once the installation runs it names the image
tag, the platform (`OpenShift` for OKD and OpenShift, `Kubernetes` otherwise),
the `port-forward` command to open the dashboard and the Secret that holds the
setup code:

```text
Aegis WAF is running with image tag latest on OpenShift. Open the dashboard with
kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090 and read the
setup code from Secret aegis-waf-secrets.
```

A failed Helm release, an unreadable release store and a failed removal each
set `Ready=False` with the Helm error in the message and an event on the
resource. `status.version`, `status.secretName` and `status.platform` repeat
the running image tag, the Secret in use and the detected platform.

## OKD and OpenShift

The Operator asks the API server which groups it serves and sets the chart's
`okd.enabled` itself: on OKD and OpenShift (the `security.openshift.io` group
is present) the fixed PostgreSQL user and group stay unset so the
`restricted-v2` policy assigns the project's own user IDs. Nothing has to be
set on the resource for that.

A `LoadBalancer` Service needs a load balancer on the cluster; without one set
`service.type` to `NodePort` or put your own Ingress in front of the
`ClusterIP` Service. A passthrough Route works for a trial, but the router
hides the visitor's address, which rate limits and blocks depend on.

## Rights

The Operator holds a namespaced `Role` in the project it is installed in. No
cluster-wide right, no wildcard. The same rules are the CSV's `permissions`.

| Resource | Verbs | Why |
| --- | --- | --- |
| `aegis.nextgridit.com/aegiswafs` | get, list, watch, update, patch | Read the resource, add and remove the finalizer that keeps the Helm release until it is removed, record which release was applied. |
| `aegis.nextgridit.com/aegiswafs/status` | get, update, patch | Write the `Ready` condition and the status summary. |
| `secrets` | get, list, watch, create, update, patch, delete | The chart creates `aegis-waf-secrets` and reads it again on every render; Helm stores its release records in Secrets of the same namespace. |
| `services` | get, list, watch, create, update, patch, delete | The chart creates the public Service; the Operator watches it and removes it with the release. |
| `apps/deployments` | get, list, watch, create, update, patch, delete | The chart creates the Aegis WAF Deployment; its readiness is part of `Ready`. |
| `apps/statefulsets` | get, list, watch, create, update, patch, delete | The chart creates the bundled PostgreSQL StatefulSet; its readiness is part of `Ready`. |
| `networking.k8s.io/networkpolicies` | get, list, watch, create, update, patch, delete | The chart creates the two network policies. |
| `events` | create, patch | Record events on the resource. |

The Operator runs one replica with the `Recreate` strategy, so an update never
runs two copies at once; it keeps no leader-election lease, which would be a
right it does not otherwise need.

## Keys, the database and removing the resource

The Operator never chooses the encryption key or a password. Without
`secrets.existingSecret` the chart generates them once into `aegis-waf-secrets`
and reuses that Secret on every later release: an update of the resource, an
update of the Operator and a restart of it all reuse the stored values, and a
release that would have to generate a new key is refused instead.

Removing the `AegisWAF` resource removes the Helm release: the Deployment, the
StatefulSet, the Service and the network policies go away. The Secret
`aegis-waf-secrets` and the database volume `data-aegis-waf-db-0` are kept. A
later `AegisWAF` in the same namespace reuses both, so saved certificates and
passwords can be read again. To remove them on purpose:

```sh
kubectl -n aegis-waf delete secret aegis-waf-secrets
kubectl -n aegis-waf delete pvc data-aegis-waf-db-0
```

Keep a copy of the Secret with your database backup. Without `encryption_key`,
saved certificates and passwords cannot be read.

## Versions and upgrades

The Aegis WAF image follows `latest` like the chart; `image.tag` selects
`stable` or a version tag. The Operator image is pinned to the version of its
package (`ghcr.io/nextgridit-team/aegis-waf-operator:v0.1.0`), as the catalogs
require, and the CSV names that fixed version.

The channel is `stable`. Version 0.1.0 is the first; a later bundle adds
`replaces: aegis-waf-operator.v0.1.0` (and the new entry in the catalog
template), which is the upgrade path OpenShift draws in the console. Updating
the Operator changes nothing in the installation until the new Operator renders
the chart; its status message says when it upgraded the release.

## Checks on a real OKD or OpenShift

These need a real cluster and were not run on a build machine with a throwaway
cluster:

- The assigned user IDs under `restricted-v2`: the PostgreSQL pod and the Aegis
  WAF pod start with the project's range, `oc get pod -n aegis-waf -o
  jsonpath='{range .items[*]}{.metadata.name} {.spec.securityContext.runAsUser}
  {.spec.containers[0].securityContext.runAsUser}{"\n"}{end}'` shows `0` (the
  image user) or the assigned one, and both pods are `Ready`.
- A passthrough Route in front of the Service: `oc expose svc/aegis-waf` then
  `oc get route aegis-waf -o jsonpath='{.spec.host}'` answers `421` for an
  unknown hostname, because the router hides the visitor's address.
- The console: the Operator appears under *Ecosystem → Software Catalog* from
  the catalog index the cluster serves, installs into its own project, and
  `AegisWAF` appears under *Installed Operators*.
- Installing from the catalog of a real cluster:
  `oc get csv -n aegis-waf-operator -o wide` shows `Succeeded` and
  `oc get subscriptions.operators.coreos.com -n aegis-waf-operator` shows the
  channel.

## Files

| Path | Purpose |
| --- | --- |
| [`deploy/operator`](../deploy/operator) | The Operator source, manifests, OLM bundle, image Dockerfile and catalog submission package |
| [`deploy/helm/aegis-waf`](../deploy/helm/aegis-waf) | The chart the Operator installs; its only description of the installation |
| [`tests/operator_olm_e2e.py`](../tests/operator_olm_e2e.py) | The throwaway-cluster check with the Operator Lifecycle Manager that CI runs |
