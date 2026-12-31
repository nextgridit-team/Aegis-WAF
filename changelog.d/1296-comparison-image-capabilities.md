---
category: Added
title: Comparison tools adapt to what each release image supports
---
- **Capability detection for comparisons.** `tests/image_capabilities.py` probes each image's management API for the declaration content types and `import_hosts` support, the API contract enforcement switch, the community mitigation `selection` setting, the policy rule limit, the following-community rule count and the dashboard asset layout. `tests/compare-detection.py`, `tests/compare-speed-images.py`, `tests/compare-traffic.py` and `tests/compare-inspection-change.py` intersect both images' capabilities and pass the same capability file to both runs, so a v1.0.x release image and the newest main build receive the same supported input.
- **Left-out parts are listed, never counted as passed.** A held-out set whose declarations an image does not support, the content-hashed dashboard layout check on an older release, the API contract enforcement phases, or a traffic inspection variant whose policy exceeds an image's rule limit is recorded under `Left out (not counted as passed)` in the harness and comparison reports.
- **Short traffic mode accepts every large-request kind.** `tests/traffic-benchmark.py --short --short-workload NAME` (and the same option on `tests/compare-traffic.py`) selects `json_fields`, `form_fields`, `multipart`, `xml`, `graphql` or `base64` instead of only JSON.
