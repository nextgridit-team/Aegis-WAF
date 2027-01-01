---
category: Added
title: Helm chart for Kubernetes, OKD and OpenShift
---
- **Helm chart.** `deploy/helm/aegis-waf` installs the same pods, Service, PostgreSQL StatefulSet and network policies as `deploy/kubernetes`, with `values.schema.json`, a chart README, an icon, a `helm test` hook and an `okd.enabled` setting for OKD and OpenShift. The image follows `latest` (or `stable` or a version tag), the chart version is its own, and an existing database can replace the bundled PostgreSQL.
- **Secrets are created once and kept.** The generated Secret `aegis-waf-secrets` holds `database_url`, `encryption_key`, `bootstrap_secret` and `postgres_password`; `helm upgrade` reuses it, `helm uninstall` keeps it and the database volume, and a reinstall with the same release name reuses both. `secrets.existingSecret` names your own Secret instead, and the chart notes never print a secret value.
- **Checked and published.** A workflow runs `helm lint`, a Go test that compares the chart render with `deploy/kubernetes` and `deploy/okd`, chart-verifier with the community profile, and a kind installation test (install, sign in, protect an application, block an attack, upgrade, uninstall and reinstall over kept data). Final releases publish the chart as a cosign-signed OCI artifact in the image registry. See [Helm chart](docs/helm-chart.md).
