---
category: Added
title: Install on Kubernetes and OKD, and a shorter Getting started
---
- **Kubernetes and OKD installs (experimental).** `kubectl apply -k deploy/kubernetes` or `oc apply -k deploy/okd` runs Aegis and PostgreSQL without root or added privileges. The dashboard is reachable only through a port-forward. The OKD files have not yet run on a real OKD cluster. See [Kubernetes and OKD](docs/kubernetes.md).
- **Getting started is three steps.** Create the secrets, start Aegis, open the dashboard. The Docker commands have not changed.
