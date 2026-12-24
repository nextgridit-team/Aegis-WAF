---
category: Added
title: client risk scoring stage 4: operator tools
---

Risk-scoring surfaces for operators, on top of the stage 2 scoring core (#209):

- **MCP client-risk operations.** `GET /api/client-risk` and `GET /api/client-risk/{id}` join the `evidence` scope and `POST /api/client-risk/{id}/forgive` the `enforce` scope of the MCP operation catalogue, so agents can list scored clients, explain one record's contributions, and forgive it.
- **Forgive.** Forgiving a client risk record zeroes it in one operation: the decayed view is returned (prior score and tier) and the record is deleted, clearing any block stored on it (enforcement arrives with stage 3, #210). Forgiving is not exemption — the client starts from zero and re-accumulates. Ids are opaque base64; foreign, expired or already-forgiven ids return the same 404 with no existence oracle and nothing audited. Successful forgiveness is audited as `risk.client_forgiven` with the actor, the record id, and the prior score and tier.
- **Policy editor.** The client risk policy section (mode with `off`/`observe`, weights, thresholds, half-life, block minutes, escalation factor) is editable in the dashboard; absence from the spec means off, and block mode arrives with stage 3.
- **Investigation risk column and tier filter.** Access-log rows carry a Risk column (tier headline, degradation notes, em dash for clean rows) and a `min_risk_tier` filter (`log`/`challenge`/`block`/`long_block` — rows whose client risk reached at least that tier) on the dashboard, the API and the bounded export.
