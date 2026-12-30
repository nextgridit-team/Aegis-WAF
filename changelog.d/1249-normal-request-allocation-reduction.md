---
category: Changed
title: Normal requests allocate less in request-value inspection
---
- **The request-value inspection passes build their working state only for a value that needs it.** The joined XML text walk, the carried-document reader, the decode-candidate pass, the JSON key and string readers and the header-name checks now test an ordinary value without copying it, lowercasing a header name or filling a map, and the JSON scanner decodes only the keys and values it reads. What is inspected, confirmed and blocked is unchanged. The per-transaction anomaly threshold values are reused instead of formatted for every request.
- **Normal request allocations are back near the v1.0.0 level.** With the normal-request benchmark from #1240 at the change commit, in interleaved runs against the merge base, the four shapes allocate 1748, 2951, 3333 and 4551 allocations per request (tiny GET, page GET, login form, JSON order): 3.5% to 8.1% fewer than the default branch before this change (1812, 3162, 3568 and 4954) and within -1.6% to +1.7% of the merge base (1718, 2940, 3332 and 4623). Allocation bytes are lower than before the change on every shape.
