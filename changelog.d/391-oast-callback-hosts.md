---
category: Added
title: Out-of-band callback hosts under public interaction services are scored
---
- **OAST callback hosts are scored at paranoia level 1.** A host labelled with 16 or more letters and digits under a public interaction-service domain (Burp Collaborator's `burpcollaborator.net` and `oastify.com`, interactsh's `interact.sh`, `oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.me` and `oast.fun`) in an argument, a body value or a request header raises the inbound anomaly score through the detection pack (rule 600160). Prose naming a service, short ordinary labels under the domain and long random labels under any other domain are unchanged.
- **Request headers join the held-out pack walk.** Recorded held-out cases now pass every header they name to the inspected request, matching the efficacy harness, so header-placed attack and look-alike cases are exercised by the package test.
