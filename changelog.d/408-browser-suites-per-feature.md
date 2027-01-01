---
category: Changed
title: Policy editor and investigation browser suites are one file per feature
---
- **Each tested behaviour lives in its own file.** The policy editor suite is now one feature file per behaviour under `tests/policy-editor-ui/features/`, loaded in numeric filename order by `tests/policy-editor-ui/suite.cjs` against a shared fixture module; the investigation suite uses the same layout under `tests/investigation-ui/`. Adding or editing a check no longer touches a single shared suite file. The loader refuses an unexpected entry in `features/`, an empty feature folder and a feature file that does not export a function.
- **No visible change.** The suite names `policies` and `investigation` are unchanged, both suites run the same assertions in the same order over the same fixture routes, and the browser runner discovers both folders as before.
