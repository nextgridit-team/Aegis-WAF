# Kubernetes and OKD

Install with the same one-line command as Docker, adding `--target kubernetes`, `--target okd` or `--target openshift` ([cluster installation](getting-started.md#install-into-a-cluster)), or with the manual steps in [Getting started](../README.md#getting-started). This page covers what comes after: the public address, updates, backups and settings. On OKD and OpenShift, use `oc` in place of `kubectl`.

**Status: experimental.** The files in [`deploy/kubernetes`](../deploy/kubernetes) and [`deploy/okd`](../deploy/okd) were tested on a one-node Kubernetes 1.37 cluster with the `restricted` pod security level. The OKD variant and its installer detection are tested with OKD-style assigned user IDs, not yet on a real OKD or OpenShift cluster. Please [report](https://github.com/nextgridit-team/Aegis-WAF/issues) what you find.

## Helm chart

The [Helm chart](helm-chart.md) in [`deploy/helm/aegis-waf`](../deploy/helm/aegis-waf) installs the same resources with one command, keeps the generated Secret and database volume across `helm uninstall`, and offers `okd.enabled` for OKD and OpenShift:

```sh
helm install aegis-waf deploy/helm/aegis-waf --namespace aegis-waf --create-namespace
```

See the [Helm chart guide](helm-chart.md) for the published chart, values, secrets and updates.

## Operator

The [Operator](operator.md) in [`deploy/operator`](../deploy/operator) installs the same chart from the OKD and OpenShift catalog and from OperatorHub.io. Create one `AegisWAF` resource with the few settings a user needs; the Operator sets `okd.enabled` from the detected platform and reports what it did in the resource's status.

## What gets installed

| Part | Details |
| --- | --- |
| Aegis | One pod, no root, no added privileges, read-only file system |
| PostgreSQL 18 | One pod with a 10 GiB volume from your default storage class |
| Service `aegis-waf` | Type `LoadBalancer`, ports 80 and 443, for your visitors |
| Network policies | Only Aegis can reach the database, if your cluster's network enforces policies |

The dashboard has no Service. It listens inside the pod only, and `port-forward` is the way in. An [AI agent](agent-access.md) on the same computer can use `http://localhost:9090/mcp` while the port-forward runs; its key must allow the source address `127.0.0.1`.

## Give Aegis a public address

```sh
kubectl -n aegis-waf get service aegis-waf
```

Point your applications' DNS names at the address under `EXTERNAL-IP`.

- **It stays `<pending>`:** your cluster has no load balancer. On your own hardware, [MetalLB](https://metallb.io/) provides one.
- **k3s:** its bundled Traefik already uses ports 80 and 443. Turn Traefik off, or put Aegis on a different address.
- **Applications in the same cluster:** use their service address as the upstream, for example `http://my-app.my-namespace.svc.cluster.local:8080`.

**OKD Routes:** a passthrough Route can send one hostname to Aegis:

```sh
oc create route passthrough my-app --service=aegis-waf --port=https --hostname=app.example.com
```

Use this for a trial only. The router hides the visitor's address, so Aegis sees all visitors as one: a rate limit or block meant for one attacker would hit everybody. Use a load balancer address for real traffic.

## Choose a version

The files use the `latest` image, the newest build. To stay on the newest finished release, set `newTag` in `deploy/kubernetes/kustomization.yaml` to `stable`; a [version tag](https://github.com/nextgridit-team/Aegis-WAF/releases) such as `v1.0.0` stays on that version until you choose another. The OKD files use the same setting. The one-line install with `--version stable` or `--version v1.0.0` sets it for you.

## Update

Make a [backup](#back-up) first: an update can change the database, and going back then needs the backup. Read [Update and recover](updating.md) before a version change.

After changing `newTag`:

```sh
kubectl apply -k deploy/kubernetes    # OKD: oc apply -k deploy/okd
kubectl -n aegis-waf rollout status deployment/aegis-waf
```

To fetch a newer `latest`:

```sh
kubectl -n aegis-waf rollout restart deployment/aegis-waf
```

Visitors cannot reach your applications for a few seconds while the pod restarts.

## Back up

```sh
umask 077
kubectl -n aegis-waf exec aegis-waf-db-0 -- pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

Keep the `secrets/` folder too, stored separately. Certificate keys and saved passwords in the backup cannot be read without `encryption_key`. See [backups and recovery](deployment.md#backups-and-recovery).

## Change settings

[Runtime settings](deployment.md#runtime-and-bootstrap-settings) are environment variables on the `aegis-waf` container in `deploy/kubernetes/app.yaml`. The pod asks for 768 MiB of memory and has no upper limit. If you add one, lower `MANAGED_ENGINE_MEMORY` (4 GiB by default) to fit below it.

These files run one copy of Aegis. The [high-availability guide](high-availability.md) covers Docker Compose only.

## Something isn't working

```sh
kubectl -n aegis-waf get pods
kubectl -n aegis-waf describe pods
kubectl -n aegis-waf logs deployment/aegis-waf
kubectl -n aegis-waf logs aegis-waf-db-0
```

- **`CreateContainerConfigError` or a pod stuck at `ContainerCreating`:** the secret `aegis-waf-secrets` is missing. Repeat the secret command from Getting started.
- **The database pod stays `Pending`:** the cluster has no default storage class.

## Remove

This deletes Aegis **and all of its data**:

```sh
kubectl delete namespace aegis-waf
```
