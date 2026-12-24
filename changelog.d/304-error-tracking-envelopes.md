---
category: Changed
title: Error-tracking envelopes and other JSON lines sent as text/plain are inspected, not refused
---

- **Browser error reports pass by default.** Error-tracking SDKs send several JSON documents, one per line, as `text/plain`. Such a body was refused by rule 200100. When every line that is not blank is a complete JSON object or array, the lines are now inspected as one JSON array. A body with any other line, or from another site, is still refused.
- **Upgrade note.** Part of `managed_signatures.text_media_types`, which is on by default, also for existing policies. An application that reads `text/plain` bodies now receives JSON lines; `off` refuses them again, together with CSV, TSV and other plain text.
