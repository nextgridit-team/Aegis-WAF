---
category: Added
title: Production deployment path that pins and verifies the image digest
---

- **`compose.production.yaml` deploys only a digest-pinned image.** The app service has no image default and no `pull_policy: always`: `AEGIS_IMAGE` must name an explicit `image@sha256:<digest>` reference, so a recreate or upgrade only ever happens when the operator changes the digest. `scripts/deploy-production.sh` is the setup command — it refuses to start without a digest-pinned `AEGIS_IMAGE` and otherwise runs `docker compose -f compose.production.yaml up -d` (extra arguments, e.g. `--force-recreate` on an upgrade, are forwarded). The `latest` quickstart stays and follows main; version tags start with `v1.0.0`.
- **The deployment guide documents the whole procedure:** finding the release digest, verifying its cosign keyless signature before deploying (the check fails on a tampered or unsigned digest), recording the currently running digest before an upgrade, upgrading to a new verified digest, rolling back to the recorded one, and the schema-compatibility rules that govern rollback.
- **`tests/production-deploy.py` verifies the properties end to end** against a disposable local registry and Compose project: the deploy script and the Compose file refuse to start without a digest-pinned `AEGIS_IMAGE`, a digest-pinned deploy recreates with the same image digest until the operator changes it, and the running container reports the pinned reference. `make production-test` runs it; the PR image workflow runs it on every build.
