---
category: Fixed
title: Installer messages name the cluster way when Docker does not answer, and oc serves the Kubernetes target
---
- **A stopped Docker daemon no longer hides the cluster way.** When the `docker` command exists but its daemon does not answer (not running, or the user may not use it) and a Kubernetes, OKD or OpenShift context is reachable, the one-line installer now says how to start Docker and also names the reachable cluster, its context and the `--target` option that installs into it, instead of stopping at the Docker advice alone.
- **`oc` can install into a plain Kubernetes cluster.** `--target kubernetes` prefers `kubectl` and falls back to `oc`, which speaks the same command set; the refusal now appears only when neither is installed and names both.
- **Tested with the stand-in tool harness.** New self-tests cover a Docker command with a stopped or unusable daemon beside a reachable cluster, and a Kubernetes install driven by `oc` alone, including the neither-tool refusal.