---
category: Added
title: Security events include a path class and an optional user agent
---
- **Request events carry `path_class` by default.** Stdout request records now include the normalized path class already used by access logs and the management API, with query strings, fragments and dynamic identifiers removed. Static path segments can still contain personal data; the privacy guide states the boundary.
- **Opt-in `user_agent` field.** Setting `SECURITY_EVENT_USER_AGENT=true` adds a bounded, control-character-escaped browser string to live request stdout events. It is off by default and is not stored for historical backfill.
- **Schema and SIEM guidance extended.** The event schema keeps version 1 with the two optional fields, and the logging guide documents the default choice plus example SIEM triggers for path-class probing and browser-string correlation.
