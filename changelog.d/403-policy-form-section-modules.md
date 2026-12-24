---
category: Changed
title: Policy editor form is split into feature section modules
---

- **Policy editor sections are now separate modules.** Each policy feature (basics, access, community, managed signatures, API settings, presets, inspection, exceptions, tuning, flood, endpoint rates, deception, bot, connection limits, client risk, rule groups and application assignments) owns its markup, mount and form reader in `web/src/policy-sections/`, while `web/src/policy-page.ts` only lists the sections in order. The rendered policy form is unchanged, so adding a policy feature adds a module instead of editing one shared template line.
