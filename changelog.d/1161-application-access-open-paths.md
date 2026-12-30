---
category: Added
title: Application access can leave single paths out of the sign-in requirement
---
- **Per-application open paths.** An application's access settings now accept `exceptions`: up to 32 entries, each an exact path or path prefix, 1–16 allowed HTTP methods and an optional source-address selection of address objects and groups. Exceptions are empty by default, so existing applications behave as before.
- **Only the login is skipped.** Inspection, rate limits, bot checks, network policy and rules stay on, `X-Aegis-Identity-*` headers and Aegis session cookies are still removed before forwarding, and an allowed request carries the `application_access_exception` access-row signal. A prefix ends at a path separator, so `/public` never opens `/publicity`.
- **Ambiguous paths keep the login.** Matching compares the literal path the application receives; any spelling a path normalizer would rewrite (dot segments, duplicate slashes), percent-encoded paths, path parameters, trailing dot segments, backslashes, control characters and path or method override headers such as `X-HTTP-Method-Override` and `X-Original-URL` never open an exception. The root path `/` and reserved `/__aegis` paths are refused.
- **Agent and restore rules.** Adding an exception needs an agent key with Enforce and a fresh `simulate_rule_impact` receipt; a tighten-only key cannot add one. Simulation uses the same matcher as the live gate. Version 3 configuration bundles carry the exceptions and apply them only when the source required access and the target already has an enabled gate.
- **Dashboard and docs.** The Application access page lists open paths in a warning and refuses `/` in the editor; the application access guide, management API reference and dashboard help describe the option.
