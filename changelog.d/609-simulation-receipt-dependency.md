---
category: Fixed
title: Unrelated configuration changes no longer void simulation receipts
---
- **Receipts bind the configuration the simulation depended on.** A receipt now stores the accepted application ids and a digest of their stored routing, headers, protection, capture, access, declarations, contracts and assigned policies, their rule library, feeds and resolved address objects and groups, plus the shared rule catalogue and signature inputs, enabled-site routing table, geolocation database and rate-state settings. Consumption recomputes that digest instead of comparing the global configuration version.
- **Unrelated changes keep a receipt valid.** Creating an unused address object, editing another application or saving identical settings no longer voids a receipt; a change to anything in the dependency, including a referenced address object or the evaluated application's policy, still refuses it with the same stale-receipt message. Expiry, single use and the binding to the issuing key and exact candidate are unchanged.
- **Upgrade note.** Schema 50 adds `dependency_sites` and `dependency_digest` to `mcp_simulations`. Receipts issued before the upgrade carry no digest and are refused; they expired within two minutes of issue, so no operator action is needed.
