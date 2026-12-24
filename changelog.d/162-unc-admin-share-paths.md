---
category: Added
title: UNC and administrative-share paths are detected
---

- **Two detection-pack rules.** A UNC path to an administrative share (`\\host\c$\…`, `admin$`, `ipc$`, forward-slash forms, any host including IPv6) and the NT device-namespace prefixes (`\\?\`, `\\.\`, `\\??\` followed by a drive, a separator or a device word) now add critical weight to the inbound score (pack rule IDs 600060 and 600061, class `path-traversal`). Plain traversal rules look for `../` and sensitive file names; these shapes match neither.
- **Precision.** Legitimate SMB shares (no `$`), custom hidden shares (`\\server\archive$`), plain Windows paths and prose that mentions a dollar amount or the UNC syntax do not match.
- **Coverage.** Query parameters, form fields, JSON values (escaped backslashes), single path segments (through path inspection), Base64-encoded values (through decode inspection) and percent-encoded values in placements no request parser decodes (multipart parts, JSON strings), through the pack rules' `urlDecodeUni` transform. Signed feed release 16.
