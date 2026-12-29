---
category: Security
title: Download-command detections read the further transfer schemes
---

- **Wider scheme coverage.** The download-command detections (rule 600110, class `shell-commands`, and rule 600193, class `value-start-commands`) score a download command that fetches a URL in any of the transfer schemes curl reads — beside the web and file-transfer schemes, the gopher, dictionary, directory, mail, telnet, rtsp, rtmp, ssh-family, windows-file-share and mqtt schemes — at the start of a value and behind a shell separator or substitution, with the command-word and argument anchors unchanged. Rule 600110 now also matches the command word, options and scheme case-insensitively, like rule 600193 already did.
- **Evidence.** New held-out cases (issue #845) cover the shapes at the start of a value and behind a separator, plain and percent-encoded in multipart parts, JSON values, form values and cookies, beside prose controls that name such URLs without a command in front of them; Go tests pin the same shapes through the in-package runtime and the prose that keeps passing.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get the widened rules with the next community feed release. A field whose value starts with a download command followed by such a URL, or carries one behind a shell separator, can now score. Exclude rule 600110 or 600193, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
