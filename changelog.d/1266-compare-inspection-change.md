---
category: Added
title: Compare an inspection change on speed and detection with one command
---
- **One command produces both required pull-request sections.** `python3 tests/compare-inspection-change.py --before-image <tag> --after-image <tag> --out <dir>` runs the normal-traffic image comparison, the inspection-heavy and hostile traffic comparison graded against the stored baseline, and the request-by-request detection comparison for both builds, then writes `inspection-comparison.md` with `## Speed, before and after` and `## Detection for each request, before and after`.
- **The sections carry figures and counts, not case names.** Each speed family is reported with both builds side by side and the stored-baseline grading. The detection section reports requests and differences per set, counts per compared field and an anonymous list of differences to explain.
- **The full per-case listing stays private.** `inspection-cases.md` lists every compared request with both sides and `inspection-differences.md` names each difference, ready for private attachment rather than a public pull request.
- **Exit status follows the gate.** The command exits 1 on an unintended detection difference or a failed speed check, and 2 on a usage or setup error; `--intended` and `--long` pass through to the detection and traffic comparisons.
