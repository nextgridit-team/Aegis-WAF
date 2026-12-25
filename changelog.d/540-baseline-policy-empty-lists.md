---
category: Fixed
title: The Applications page renders policies that store empty lists as null
---

- **Seeded baseline policies no longer hide the Applications page behind a workspace error.** The baseline policy's network and rule lists are stored as `null` when empty; the overview and detail now treat absent lists as empty and show the policy's protection components. Previously a JavaScript error replaced the page with "Workspace unavailable".
- **Regression coverage.** The Applications fixture covers a baseline policy response with null lists, and the full Docker/Pebble browser suite passes end to end.
