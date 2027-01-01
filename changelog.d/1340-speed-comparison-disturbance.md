---
category: Changed
title: Speed comparisons notice when the computer is disturbed
---
- **Alternating rounds and medians.** `tests/compare-speed-images.py` and `tests/compare-traffic.py` measure both builds in alternating before/after rounds (before, after, after, before; at least three pairs), compare the medians and show each median with its minimum-to-maximum range.
- **Control and disturbance.** Every measurement carries a control: the direct-upstream throughput for the image comparison or a fixed computation for the traffic comparison. A round whose control moves by more than 10% between its two halves or from earlier rounds is repeated up to three attempts; a round that stays disturbed ends as `disturbed` (exit status 3) instead of pass or fail.
- **Host load in the report.** Each round records the load average and CPU busy percentage of the host while each measurement ran (including the benchmark's own processes; the control value flags other load) and shows them in the JSON and Markdown reports.
- **Shorter windows for traffic comparisons.** `tests/compare-traffic.py` passes `--short-windows comparison` so a three-pair short comparison stays under five minutes, while the nightly and standalone `tests/traffic-benchmark.py --short` keep their previous measurement windows.
- **Self-tests.** Quiet runs, a disturbed round that is repeated, a run that stays disturbed and a true 15% slowdown are covered without Docker.
