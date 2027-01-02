# Aegis WAF Helm chart

Installs Aegis WAF with PostgreSQL 18 on Kubernetes, OKD and OpenShift. The
chart renders the same pods, Service, database and network policies as
[`deploy/kubernetes`](../../kubernetes), with the same pod restrictions: no
root, no added privileges, a read-only file system, and a private management
port reachable only through `port-forward`.

## Install

From the published chart registry:

```sh
helm install aegis-waf oci://ghcr.io/nextgridit-team/aegis-waf-chart \
  --namespace aegis-waf --create-namespace
```

From a checkout of this repository:

```sh
helm install aegis-waf deploy/helm/aegis-waf \
  --namespace aegis-waf --create-namespace
```

Resource names are fixed (`aegis-waf`, `aegis-waf-db`, `db`,
`aegis-waf-secrets`) so the chart installs the same objects as
`deploy/kubernetes`. Keep one Aegis installation per namespace and use the same
release name (`aegis-waf`) when you reinstall over kept data.

Open the private dashboard:

```sh
kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090
```

Then open <http://localhost:9090/> and enter the setup code from the Secret. The
chart notes never print a secret value.

## What gets installed

| Part | Details |
| --- | --- |
| Deployment `aegis-waf` | One pod, no root, no added privileges, read-only file system, `Recreate` strategy |
| Service `aegis-waf` | Type `LoadBalancer`, ports 80 and 443, `externalTrafficPolicy: Local` |
| StatefulSet `aegis-waf-db` | PostgreSQL 18, one pod, a 10 GiB volume from your default storage class, volume retained when the StatefulSet is removed |
| Service `db` | Headless Service for PostgreSQL |
| NetworkPolicy `aegis-waf` | Only the public listeners accept inbound connections |
| NetworkPolicy `aegis-waf-db` | Only Aegis may reach the database |
| Secret `aegis-waf-secrets` | Created once, kept on uninstall; or name your own with `secrets.existingSecret` |

The management dashboard has no Service. Reach it through `port-forward` only.

## Image tag and chart version

The image follows `latest` by default. Set `image.tag` to `stable` for the
newest finished release, or to a version tag such as `v1.0.0` to stay on it:

```sh
helm upgrade aegis-waf oci://ghcr.io/nextgridit-team/aegis-waf-chart \
  --namespace aegis-waf --reuse-values --set image.tag=stable
```

`image.pullPolicy` defaults to `Always`, so any pod restart fetches the newest
build of the selected tag. Because an upgrade with unchanged values changes
nothing, refresh a newer `latest` with a rollout restart:

```sh
kubectl -n aegis-waf rollout restart deployment/aegis-waf
```

The chart's own version (`Chart.yaml` `version`) is independent of the image
tag and follows its own releases.

## Secrets

Without `secrets.existingSecret`, the chart creates the Secret
`aegis-waf-secrets` with these keys and mounts them as files:

| Key | Used by | Value |
| --- | --- | --- |
| `database_url` | Aegis | PostgreSQL connection URL |
| `encryption_key` | Aegis | 32 random bytes, base64 encoded |
| `bootstrap_secret` | Aegis | First-run setup code |
| `postgres_password` | PostgreSQL | Generated when PostgreSQL is bundled |

The values are generated once and never replaced: `helm upgrade` reuses the
stored Secret through a lookup, a changed setting cannot regenerate the
encryption key or the generated database password, and a second `helm install`
with the same release name after `helm uninstall` reuses the kept Secret. Keep a
copy of the Secret and the database: without `encryption_key`, saved
certificates and passwords cannot be read.

To use your own Secret, set `secrets.existingSecret`. It must hold the keys in
the table above (`postgres_password` only when `postgres.enabled` is true). The
chart then creates no Secret and never modifies yours.

**Never put secrets in Helm values.** Every value passed on the command line or
in a values file is stored in the Helm release data (a Secret in the release
namespace by default), readable to anyone who can read Secrets there and
copied into shell history. Use `secrets.existingSecret` for material you want
to manage yourself, and keep passwords out of `extraEnv` and
`externalDatabase.url` where you can.

## PostgreSQL or an existing database

PostgreSQL is included by default (`postgres.enabled: true`) with a
`postgres.storage` volume (10Gi) from your default storage class
(`postgres.storageClassName` overrides it).

To use an existing PostgreSQL database, disable the bundled one and give its
URL:

```sh
helm install aegis-waf deploy/helm/aegis-waf \
  --namespace aegis-waf --create-namespace \
  --set postgres.enabled=false \
  --set externalDatabase.url='postgres://user:password@db.example.com:5432/aegis_waf?sslmode=verify-full'
```

The URL is stored in Helm's release data, so `secrets.existingSecret` is the
safer choice: create a Secret holding `database_url`, `encryption_key` and
`bootstrap_secret` (`postgres_password` is not needed), then set
`secrets.existingSecret` instead of `externalDatabase.url`. The init container
waits for the host and port named in the URL before Aegis starts.

The bundled PostgreSQL database name and user are fixed to `aegis_waf`, as in
`deploy/kubernetes`.

## OKD and OpenShift

Set `okd.enabled=true` on OKD or OpenShift. This leaves `runAsUser`,
`runAsGroup` and `fsGroup` unset on the PostgreSQL pod so the cluster's
`restricted-v2` policy assigns its own user IDs, the same change `deploy/okd`
makes for the plain manifests:

```sh
helm install aegis-waf deploy/helm/aegis-waf \
  --namespace aegis-waf --create-namespace --set okd.enabled=true
```

A passthrough Route can front the Service for a trial, but the router hides the
visitor's address, so use a load balancer address for real traffic.

## Settings

| Value | Default | Meaning |
| --- | --- | --- |
| `image.repository` | `ghcr.io/nextgridit-team/aegis-waf` | Application image |
| `image.tag` | `latest` | `latest`, `stable` or a version tag |
| `image.pullPolicy` | `Always` | Pull policy for the application image |
| `service.type` | `LoadBalancer` | Service type: `LoadBalancer`, `NodePort` or `ClusterIP` |
| `service.externalTrafficPolicy` | `Local` | Keeps the visitor's address; ignored for `ClusterIP` |
| `service.httpPort` / `service.httpsPort` | `80` / `443` | Public Service ports |
| `service.annotations` | `{}` | Annotations for the Service |
| `okd.enabled` | `false` | Leave the fixed PostgreSQL user and group unset |
| `secrets.existingSecret` | `""` | Existing Secret with the required keys |
| `postgres.enabled` | `true` | Include PostgreSQL |
| `postgres.image.repository` / `tag` / `pullPolicy` | `postgres` / `18-alpine` / `IfNotPresent` | PostgreSQL image |
| `postgres.storage` | `10Gi` | Database volume size |
| `postgres.storageClassName` | `""` | Storage class; empty uses the cluster default |
| `postgres.resources` | requests `100m` / `256Mi` | PostgreSQL container resources |
| `externalDatabase.url` | `""` | Existing PostgreSQL URL when `postgres.enabled` is false |
| `resources` | requests `250m` / `768Mi` | Aegis container resources |
| `extraEnv` | `[]` | Extra environment variables for the Aegis container |

Wrong values are refused with a message naming the field, by
`values.schema.json` or by the chart's own checks (for example an external
database URL missing when `postgres.enabled` is false, or an `extraEnv` name
the chart already sets). Runtime settings from
[deployment.md](../../../docs/deployment.md#runtime-and-bootstrap-settings) can be set
through `extraEnv`. This chart runs one copy of Aegis; the
[high-availability guide](../../../docs/high-availability.md) covers Docker Compose only.
Add `resources.limits.memory` if you want an upper bound and lower
`MANAGED_ENGINE_MEMORY` below it.

## Update and back up

Back up first: an update can change the database schema.

```sh
umask 077
kubectl -n aegis-waf exec aegis-waf-db-0 -- pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

Keep the Secret (or your own Secret and its `encryption_key`) with the backup.
Upgrade with your values:

```sh
helm upgrade aegis-waf oci://ghcr.io/nextgridit-team/aegis-waf-chart \
  --namespace aegis-waf --reuse-values
```

Visitors cannot reach your applications for a few seconds during the
`Recreate` restart.

## Uninstall

```sh
helm uninstall aegis-waf --namespace aegis-waf
```

`helm uninstall` keeps the Secret `aegis-waf-secrets` and, with the bundled
database, the PersistentVolumeClaim `data-aegis-waf-db-0`. A later
`helm install` with the same release name reuses both, along with the stored
data. To remove them on purpose:

```sh
kubectl -n aegis-waf delete secret aegis-waf-secrets
kubectl -n aegis-waf delete pvc data-aegis-waf-db-0
```

Or delete the namespace, which removes everything in it.

## Tested versions

The manifests use APIs available from Kubernetes 1.27 and are validated against
Kubernetes 1.27 through 1.37 with kubeconform. The chart was tested on a
one-node Kubernetes 1.37 cluster (kind) with the `restricted` Pod Security
Standard: install, `helm test`, sign-in through `port-forward`, an application
proxying to an upstream, a blocked attack with a benign control, an upgrade, an
uninstall that kept the Secret and database volume, and an install over the kept
data. A real OKD or OpenShift cluster was not tested: the `okd.enabled` render
is compared with `deploy/okd`, leaves `runAsUser`, `runAsGroup` and `fsGroup`
unset, and is accepted by the API server, but scheduling a pod without a fixed
user ID needs the cluster's own policy.
