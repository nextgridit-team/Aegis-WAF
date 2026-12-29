---
category: Added
title: Flood test measures what visitors see during an attack
---
- **Flood test harness.** `tests/flood-test.py` extends the resource-exhaustion harness with an isolated two-application stack and single-address, distributed and mixed floods across IPv4 and IPv6, HTTP and HTTPS, and kept-alive or fresh connections. It records visitor success and wait times for both applications, attack responses, memory, CPU, open connections, database growth, lost access-log entries, recovery time and dashboard/API/MCP availability, with a short nightly mode and a full manual matrix.
- **Capacity results guide.** `docs/flood-results.md` states the capacity goals agreed after the first measurement and explains in plain words what the measured machine handled, and that a full internet line can only be solved in front of Aegis.
- **Nightly short run.** `.github/workflows/nightly-flood.yml` runs the short mode every night and uploads its reports for seven days; it is not a merge check.
