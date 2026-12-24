---
category: Changed
title: The management API contract is served from its area files
---
- **No more generated twins.** `docs/management-api.md` and `internal/app/agent_management_contract.md` — two byte-identical generated copies that changed in 50 and 48 of the last 115 commits and conflicted on every API change — are gone. The Go binary embeds the area files under `docs/management-api/` directly and concatenates them at startup for the `get_management_contract` MCP tool, so the area files are the single source of truth with nothing to regenerate; `make management-api-check` and CI now prove the served contract equals the area files on disk.
- **The hotspot area file is split.** `03-address-objects-geo-agents.md` — which held three unrelated areas and changed in 19 of those commits — is now six focused area files (address objects, geolocation and location dashboards, agent access and keys, managed signatures, agent scopes, dashboards and live traffic), with the rest renumbered to keep the contract order.
