---
category: Added
title: Compare detection request by request between two builds with one command
---
- **One command compares every request between two images.** `python3 tests/compare-detection.py --before-image <tag> --after-image <tag> --out <dir>` runs the full attack, legitimate and held-out sets of `tests/efficacy.py` on both builds and stores each request's decision, matched rules, anomaly score and inspection state under a stable name (`legit/<id>`, `heldout/<set>/<id>` or `gotestwaf/<test hash>`).
- **Every difference is listed by request.** The comparison fails on a differing decision, matched-rule set, anomaly score or inspection state, and on a request that is missing on one side or was not inspected, unless the request is named in the explicit `--intended` list. Random parts such as request IDs and timestamps do not count.
- **Saved snapshots compare without a stack.** `--before-file` and `--after-file` compare two saved request snapshots; `tests/efficacy.py --request-records <file>` records one build's snapshot by itself.
- **An incomplete recording fails the run.** The run refuses to write a snapshot unless it captured every request GoTestWAF counted as sent, and reports the request count of each set, so a request missing from the recording cannot pass as no difference.
