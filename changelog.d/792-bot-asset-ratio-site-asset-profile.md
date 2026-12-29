---
category: Fixed
title: Bot asset ratio is scored only where the application serves static assets
---

- **`bot_asset_ratio` no longer fires for a browser on a site with no static assets.** Session behaviour now learns, per application, whether an allowed, unflagged request fetched a static asset path the upstream answered successfully (a 404 is not evidence the site serves the path); the ratio signal (five page reads with no static asset) is scored only on such an application, so an all-inline site with nothing to fetch no longer records it. The signal, its weight and the defaults are unchanged. The learned asset profile follows the same field-learning poisoning bar as the endpoint model: a request that produced a stage 2 bot signal or was blocked or flagged teaches neither.
- **A request that produced a stage 2 bot signal no longer teaches the endpoint model.** The field-learning poisoning bar now covers the session behaviour, endpoint sequence and reputation signals as well as the stage 1 bot score and rule hits.
- **Bot efficacy harness.** The scenario model gains an optional `warmup` request list, run from the harness host before a scenario's sequence to establish site state; the scripted-scraper scenario warms up the application's stylesheet first so the site is known to serve static assets before the scraper's session starts.
