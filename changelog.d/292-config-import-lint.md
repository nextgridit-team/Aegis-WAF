---
category: Changed
title: config-backup import lint debt cleared
---

- The config-import path — request decoding, the transaction wrapper and every per-family importer (addresses, certificates, signature sets, sites, rules, policies, rule feeds, alerts, settings) — was rewritten into focused files with checked errors throughout, replacing the monolithic importer that carried the tracked lint findings. Import behavior is identical; existing import tests are unchanged and new tests cover rule re-import matching, missing alert channels, rule-feed subscription and rate-state settings restore.
