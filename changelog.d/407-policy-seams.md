---
category: Changed
title: Split the policy domain into types, validation and persistence files
---
- **Policy code lives by seam.** The policy types, validation and normalization helpers and persistence helpers now live in their own files, and the policy API file keeps its handlers, route registration and the legacy functions over the size limits. The move is pure: every declaration is unchanged and the policy tests pass without modification.
