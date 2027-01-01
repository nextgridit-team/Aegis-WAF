---
category: Changed
title: Nightly traffic benchmarks use marks for hosted runners
---
- **Per-machine traffic marks.** The nightly traffic benchmark now reads its own pass-mark file, `tests/traffic_benchmark_nightly_baseline.json`, keyed to the 4-processor GitHub-hosted runner class, while the comparison-host marks in `tests/traffic_benchmark_baseline.json` stay unchanged. Baseline files record their runner class, processor count and provenance, and the benchmark report names the effective marks, the host's processor count and where the marks came from. Visitor correctness, no replica restart and no uninspected Block-mode request stay fixed hard conditions.
