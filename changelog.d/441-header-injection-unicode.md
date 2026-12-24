---
category: Added
title: The detection pack scores response-header injection attempted through a Unicode line-break substitute
---

- **New pack rule 600100 (class `header-injection`).** The classic CRLF rules score a literal CR or LF before a response-header name in the path, query or a form value; the same injection attempted through a character some servers and clients normalize into a line break was not scored — the CJK characters U+560D and U+560A (the one GoTestWAF crlf bypass on main) and the Unicode line separators U+2028 and U+2029. The rule matches such a sequence followed by a response-header name and colon — `Set-Cookie`, `Location`, `Refresh`, `Content-Type`, `Content-Disposition` or `X-Frame-Options` — in path segments, query values and form values, percent-encoded or raw. CJK prose containing those characters, percent-encoded UTF-8 paths, an ordinary colon after CJK text and header names in prose without the line-break character do not match.
- **Held-out set `header-injection-unicode`** (11 attacks, 9 benign look-alikes) recorded on main before the fix; the pack walk covers it and the rule blocks every attack case.
