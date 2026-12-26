---
category: Added
title: Run the operator tasks with a real agent before each release
---
- **One command runs the six operator tasks before a release.** `tests/ai-operator-release-trial.py` starts the throwaway trial stack from a release candidate image, runs routing, explanation, narrow-exception, temporary-block, change-finding and undo tasks through the bundled skill and MCP tools with a model endpoint the runner supplies, and reports pass or fail per task with the calls, bytes read and refusals. It compares the result with the previous release's report and exits non-zero when a task that passed before fails now; no credential is written to the repository or the report.
- **Release instructions name the step.** The release gate rehearsal and the release tag guide require this trial against the candidate digest before a release tag is pushed.
