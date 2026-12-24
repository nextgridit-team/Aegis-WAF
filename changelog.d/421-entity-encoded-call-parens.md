---
category: Added
title: event handlers with entity-encoded call parentheses
---

- **A pack rule scores event handlers calling script sinks through entity-encoded parentheses.** A payload such as `&gt; src onerror=confirm&amp;lpar;1&amp;rpar;&lt;` carries no literal tag and no literal parenthesis — the angle brackets and the call are HTML character references, encoded once or more — so the tag-matching XSS filters and the paren-matching sinks do not see it; in a URL query the raw ampersands shred the payload across parameters, which is how both remaining GoTestWAF community-xss bypasses passed. Rule 600043 (class modern-xss, paranoia level 1, scoring only) matches an `on<name>=` handler followed by one of the known script sinks and the encoded opening parenthesis — named (`&lpar;`), decimal (`&#40;`) or hexadecimal (`&#x28;`), with any number of `&amp;` layers — across the raw undecoded request URI and the parsed arguments, names and body. Ordinary markup and prose (entity-encoded tags with no handler, parenthetical prose, an on-prefixed word before an equals sign, a handler calling an application function, a sink word in prose without a handler) do not match.
