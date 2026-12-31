---
category: Changed
title: The rehearsal MCP helper meets the engineering standard
---
- **The rehearsal MCP helper is split into small documented steps.** The long entry point now parses its flags, builds the TLS client, connects, dispatches the scenario and writes the report through named helpers, so the function-length and complexity limits hold.
- **Every diagnostic and report write is checked.** Stderr messages go through one helper that checks the write result, failed flag parsing keeps the flag package's own usage text and exit status, and the report encoder returns its marshal and write errors instead of discarding them. No scenario, check name, report field or exit status changes.
- **Evidence.** At the commit carrying this change, the strict profile reports 0 findings in `tests/rehearsal-mcp` (down from 14: one function-length, one complexity, 11 unchecked format writes and one control-flag parameter). Unit tests pin flag parsing, TLS setup, report output and check details; the built binary's stderr, stdout and exit status match the previous build byte for byte on the offline flag and connection-failure paths.
