---
category: Fixed
title: MCP operation discovery reports restriction tags and key boundaries
---
- **Discovery no longer presents scope visibility as executability.** `list_management_operations` keeps its `operation`, `required_scope`, `boundary` and `input_help` fields, and adds `restriction_index` (restriction tags mapped to zero-based positions in `operations`) and `restriction_help` (what each tag means).
- **Restrictions reflect enforcement.** Each route carries its application-boundary mechanism (`workspace_only`, path, target, payload, query filter or filtered reads) plus applicable `simulation_receipt`, tighten-only (refusal, ownership, non-loosening, application removal, lifetime and caps) and `management_read_excluded` tags, derived from the same route tables and tighten-only allowlist the request path enforces.
- **Scoped discovery guidance.** The bundled skill and agent documentation describe how single-application and multi-application keys discover applications, policies and per-application evidence, and why a shared policy needs every assigned application in scope for reads, saves and edits.
- **Recommended start stays within budget.** The detailed policy-save, WebSocket protection, alert-default and human-approval notes moved verbatim from the skill start text to its playbooks reference, keeping the start sequence under 34 KB.
