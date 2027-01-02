---
category: Security
title: Rule actions keep their strength under the agent-key boundary
---
- **Keys that may only strengthen protection now judge a rule's action by its strength on every rule operation.** Activation, edit and rollback share one comparison: observe may not replace another action, block may not be replaced by a different action, and the deception actions (divert, tarpit, decoy) may replace each other and be strengthened. Every ordered pair of actions is pinned by a table test, and route-level probes cover activation, edit and rollback for the key's own rules and for protection another actor carries.
