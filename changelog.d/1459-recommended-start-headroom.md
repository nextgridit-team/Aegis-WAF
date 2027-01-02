---
category: Changed
title: The agent skill start text and discovery help are shorter, restoring room under the recommended-start budget
---
- **More room in the recommended start.** The bundled skill start text moves detailed posture, dashboard, protection-check and policy-save wording into its playbooks reference and shortens its scope and reference summaries; the `list_management_operations` restriction and input help strings are shorter too. On the 6-policy "following policies on All available" scenario the recommended start reads 32,700 bytes (11,219 skill + 15,920 operations + 1,160 applications + 2,314 policies + 2,087 rule schema), down from 34,736 bytes: 2,116 bytes under the 34,816-byte budget instead of 80. No tool, route or field changed; measured at the commit carrying this change.
