---
category: Security
title: A scoped exclusion for a parameter no longer exempts a differently spelled argument that folds to the same name
---

- **Folded spellings stay inspected.** The engine also files query, urlencoded and multipart arguments under the name a PHP application folds them to (leading spaces dropped, spaces, dots and an unclosed bracket become underscores, the name ends at the first NUL). A rule that selects an argument by name (`ARGS:_method` of CRS rule 920650 or `ARGS:_charset_` of 922100, or any such rule in a curated or community set) reports the literal entry and a folded alias under the same key, and a scoped exclusion's parameter removal compares keys: an exclusion naming the literal parameter also exempted an argument sent under a different spelling that folds to it.
- **The exclusion stops applying instead of widening.** A parameter whose literal name the transaction files a folded alias under is declined for that request, so the rule keeps inspecting both spellings. Exclusions whose parameter has no folded spelling in the request apply exactly as before, and an exclusion naming the spelling the request actually sent is unaffected.
- **Evidence.** Regression tests cover rule 920650 with the literal and the folded spelling in the query string and in a urlencoded form body, a mixed request that carries both, and a request forwarded after the exclusion was declined. Documented under [false-positive tuning](docs/security-tuning.md).
