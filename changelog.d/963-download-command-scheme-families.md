---
category: Security
title: Download-command detections read the remaining scheme families
---

- **Wider scheme coverage.** The download-command detections (rule 600110, class `shell-commands`, and rule 600193, class `value-start-commands`) score a download command that fetches a URL in any of the scheme families curl reads — beside the web, file-transfer and other transfer protocols, the WebSocket, streaming-media (`rtmpt`, `rtmpe`, `rtmpts`, `rtmpte`) and content-addressed (`ipfs`, `ipns`) scheme families — at the start of a value and behind a shell separator or substitution, with the command-word and argument anchors unchanged.
- **Evidence.** New held-out cases (issues #963 and #995) cover the shapes at the start of a value and behind a separator, plain and percent-encoded in multipart parts, JSON values, form values and cookies, beside prose controls that name such URLs without a command in front of them; Go tests pin the same shapes through the in-package runtime and the prose that keeps passing.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get the widened rules with the next community feed release. A field whose value starts with a download command followed by such a URL, or carries one behind a shell separator, can now score. Exclude rule 600110 or 600193, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
