---
category: Changed
title: Function-call expressions naming credentials or system tables are refused again
---

- **Credential and system names keep their weight.** The function-call exception for automation expressions (#484) accepted any plain field name as an argument, so `trim(password)`, `lower(user_password)`, `trim(token)` or `trim(information_schema)` were treated like `trim(message)`. The weight of 942100 and 942151 is no longer left out when an argument is a name that stands for a credential (`password`, `passwd`, `pwd`, `passphrase`, `secret`, `token`, `apikey`, `hash`, `salt`, `credential` and similar) or names a system table or column (`table_name`, `column_name`, `information_schema` and similar). Names are compared as whole words without regard to case, split at underscores and capitals, so `user_password` and `userPassword` are found and `tokenizer` is not.
- **Ordinary expressions still pass.** `trim(message)`, `lower(email)`, `concat(name, ' <', email, '>')` and `length(message) > 20` keep the exception. The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
