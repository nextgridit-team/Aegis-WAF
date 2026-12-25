---
category: Changed
title: Function calls in automation expressions are no longer refused as SQL
---

- **Ordinary function-call expressions pass by default.** libinjection (942100) reads every function call as SQL, and rule 942151 reads the names of the functions that are also SQL functions, so automation expressions such as `trim(message)`, `lower(email)` or `concat(name, ' <', email, '>')` were refused. The weight of those two rules on an argument is no longer counted when every value is one call, or one comparison between a call and a number such as `length(message) > 20`, made only of a fixed list of pure text functions, plain identifiers, numbers and short single-quoted texts whose content holds no quote, backslash, escape, comment, semicolon, parenthesis or SQL keyword.
- **SQL still blocks.** Unknown functions, functions with an effect on the session or server such as `sleep`, `benchmark` and `load_file`, subqueries, quoted SQL, comments, escapes, comparisons to fields or texts, boolean operators, a second expression and anything else beside the call count as before. A value that cannot be told apart from a SQL expression stays refused.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing function-call expressions in one application only, use a separate policy there.
