# Helm chart

Install Aegis WAF with PostgreSQL on Kubernetes, OKD or OpenShift from the
published Helm chart. The chart renders the same pods, Service, database and
network policies as [`deploy/kubernetes`](../deploy/kubernetes), with the same
pod restrictions: no root, no added privileges, a read-only file system, and a
private management port reachable only through `port-forward`.

**Status: experimental.** The chart was tested on a one-node Kubernetes 1.37
cluster (kind) with the `restricted` Pod Security Standard, including an
install over kept data. OKD and OpenShift were not tested on a real cluster:
the `okd.enabled` setting is covered by rendering the manifests against
[`deploy/okd`](../deploy/okd) and by an API-server dry-run of that render,
which leaves the fixed user and group unset.

## Install

```sh
helm install aegis-waf oci://ghcr.io/nextgridit-team/aegis-waf-chart \
  --namespace aegis-waf --create-namespace
```

From a checkout, use `deploy/helm/aegis-waf` in place of the registry address.
Resource names are fixed (`aegis-waf`, `aegis-waf-db`, `db`,
`aegis-waf-secrets`) so the chart matches the plain manifests; keep one
installation per namespace and use the same release name when you reinstall.

Open the private dashboard and enter the setup code from the generated Secret:

```sh
kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090
```

The chart notes print the port-forward command and never a secret value.

## Image version and chart version

The image follows `latest` by default. Set `image.tag` to `stable` for the
newest finished release, or to a version tag such as `v1.0.0` to stay on it:

```sh
helm upgrade aegis-waf oci://ghcr.io/nextgridit-team/aegis-waf-chart \
  --namespace aegis-waf --reuse-values --set image.tag=stable
```

`image.pullPolicy` is `Always`, so any pod restart pulls the newest build of the
selected tag. To refresh a newer `latest` without changing a setting:

```sh
kubectl -n aegis-waf rollout restart deployment/aegis-waf
```

The chart version in `Chart.yaml` is its own; it does not follow the image tag.
See [Choose a version](kubernetes.md#choose-a-version) for the tag meanings.

## Secrets

Without `secrets.existingSecret`, the chart creates the Secret
`aegis-waf-secrets` with `database_url`, `encryption_key`, `bootstrap_secret`
and (with PostgreSQL included) `postgres_password`. The values are generated
once and never replaced: `helm upgrade` reuses the stored Secret, a changed
setting cannot regenerate the key or database password, and a second install
with the same release name after `helm uninstall` reuses the kept Secret. Keep
a copy of the Secret with your database backup; without `encryption_key`, saved
certificates and passwords cannot be read.

`secrets.existingSecret` names your own Secret with the same keys instead;
the chart then creates no Secret and never changes yours.

Values passed on the command line or in a values file are stored in the Helm
release data (a Secret in the release namespace by default) and copied into
shell history, so keep passwords out of `externalDatabase.url` and `extraEnv`.
Use `secrets.existingSecret` for material you manage yourself.

## PostgreSQL or an existing database

PostgreSQL 18 is included by default (`postgres.enabled: true`) with a 10 GiB
volume from your default storage class. To use an existing PostgreSQL server:

```sh
helm install aegis-waf deploy/helm/aegis-waf \
  --namespace aegis-waf --create-namespace \
  --set postgres.enabled=false \
  --set externalDatabase.url='postgres://user:password@db.example.com:5432/aegis_waf?sslmode=verify-full'
```

Create a Secret holding `database_url`, `encryption_key` and
`bootstrap_secret` and set `secrets.existingSecret` instead to keep the URL out
of Helm's release data. The init container waits for the host and port in the
URL before Aegis starts.

## OKD and OpenShift

Set `okd.enabled=true` so the chart leaves `runAsUser`, `runAsGroup` and
`fsGroup` unset on the PostgreSQL pod and the cluster's `restricted-v2` policy
assigns its own user IDs, the same change [`deploy/okd`](../deploy/okd) makes:

```sh
helm install aegis-waf deploy/helm/aegis-waf \
  --namespace aegis-waf --create-namespace --set okd.enabled=true
```

A passthrough Route can front the Service for a trial, but the router hides the
visitor's address; use a load balancer address for real traffic.

## Update, back up and uninstall

Back up before an update, as in [Back up](kubernetes.md#back-up):

```sh
umask 077
kubectl -n aegis-waf exec aegis-waf-db-0 -- pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

Keep the Secret with the dump. Upgrade with your values:

```sh
helm upgrade aegis-waf oci://ghcr.io/nextgridit-team/aegis-waf-chart \
  --namespace aegis-waf --reuse-values
```

`helm uninstall aegis-waf --namespace aegis-waf` removes the workloads and
keeps the Secret `aegis-waf-secrets` and the database volume
`data-aegis-waf-db-0`; a later install with the same release name reuses both.
To remove them on purpose:

```sh
kubectl -n aegis-waf delete secret aegis-waf-secrets
kubectl -n aegis-waf delete pvc data-aegis-waf-db-0
```

The chart README in [`deploy/helm/aegis-waf`](../deploy/helm/aegis-waf) lists
every value with its default. Wrong values are refused with a message naming
the field. This chart runs one copy of Aegis; the
[high-availability guide](high-availability.md) covers Docker Compose only.
