---
category: Fixed
title: Unchecked errors in administration and settings are handled or documented
---
- **Administration and settings paths no longer ignore errors.** Transaction rollbacks report unexpected failures, JSON encoding failures are returned instead of saving empty or partial settings, and response encoding returns an internal error instead of an empty success. Address, cookie, URL, certificate, bcrypt and integer parse errors are handled, and the best-effort session refresh and MCP tool-result failures carry narrow documented exceptions.
- **Strict lint is clean for the listed files.** The reported 101 ignored or mis-compared error places in the 25 administration and settings files now report none under `errcheck`, `errchkjson`, `nilerr`, `errorlint`, `forcetypeassert` and `gosec` G104.
