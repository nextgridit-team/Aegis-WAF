---
category: Added
title: Published image covers 64-bit ARM as well as Linux/amd64
---
- **One image tag for two platforms.** The published tag is now a single `linux/amd64` and `linux/arm64` OCI image index, so the same compose file and installation commands work on 64-bit ARM hosts. The dashboard and Go stages build on the native builder and the ARM binary is cross-compiled; only the small final stage runs under emulation, keeping the amd64 path native.
- **ARM build and checks run in their own job, in parallel with the amd64 build and checks.** The ARM image is cross-compiled on the native builder and checked on an ARM runner: the merge queue builds `linux/arm64` natively and runs the ARM checks before a change enters main; on main and release builds the `linux/arm64` variant is pulled onto an ARM runner and started with PostgreSQL, checking healthy status, sign-in, a proxied request and a blocked attack, then running the attack regression suite on ARM. Publishing waits for both the amd64 and ARM checks and a failure stops publishing; ARM builds and checks never run on pull requests, and the existing amd64 merge-queue check is unchanged.
- **Release metadata covers the whole index.** Signing, cosign verification, release evidence (which now records the platforms) and the source revision label apply to the multi-platform index digest.
- **Experimental support documented.** The README and deployment guide state that the image runs on 64-bit ARM (Raspberry Pi 4 and 5, Apple silicon Macs through Docker) as experimental until #708 has measured it on a Raspberry Pi.
