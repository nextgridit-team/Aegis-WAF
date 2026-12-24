---
category: Changed
title: Browser CSP reports and text/plain beacons are inspected, not refused
---

- **CSP reports and `navigator.sendBeacon` strings pass by default.** CRS 920420 refused `application/csp-report` and `text/plain`. CSP reports are now inspected as JSON. A `text/plain` body is inspected as JSON when it is JSON, otherwise as text and as form fields. A `text/plain` body that looks like another format (markup, broken JSON, multipart), or that a browser sends from another site, is still refused, now by rule 200100 with its own reason.
- **Upgrade note.** Applies to every policy with `managed_signatures.text_media_types` `on`, the default, and without an `allowed_content_types` list. Policies with such a list behave as before. An application that reads `text/plain` bodies now receives them; set `text_media_types` to `off` to refuse them again, together with CSV and TSV.
