---
category: Added
title: Decode-and-inspect for Base64 payloads
---

- **Base64-encoded values are inspected.** Managed signatures now decode argument, cookie, header, path-segment and raw-body values that are Base64 (either alphabet, padded or not, up to 2 nested layers) into text (valid UTF-8, control characters kept) and run them through the CRS attack detectors (LFI, RFI, RCE, PHP, generic, XSS, SQLi, Java) with the policy's paranoia, threshold and exclusions. Credential headers (`Authorization`, `Proxy-Authorization`) and encoded binary are skipped. Blocks carry the `decoded_signature` signal and a `decoded` evidence list naming the field, the transformation chain and the rule IDs, never the decoded text. Bounds: 512 values, 256 KiB decoded text per request, 64 KiB per encoded text value, 2 layers; exceeding one records inspection `decode_limit` and rejects in Block mode.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. A request whose Base64 text decodes to something the CRS detectors already block in plain form is now blocked too. To scope it, add a parameter-scoped exclusion (it covers the decoded form of that parameter); to restore the previous behavior for a policy, set `managed_signatures.decode_inspection` to `off`.
