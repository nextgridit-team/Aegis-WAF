---
category: Fixed
title: More credential and system name spellings are refused in function-call expressions
---

- **More credential and system field names keep their weight.** The sensitive-name check behind the function-call exception for automation expressions (#484, #542) missed leetspeak digits inside a word (`pa55word`), hash-algorithm names (`sha256`, `md5`), truncated credential words (`pw`, `cred`, `pass`), joined names without a separator or capital (`userpwd`) and SQL Server system tables (`sysobjects`, `syscolumns`). It now reads digits as the letters they commonly stand for, recognizes hash-algorithm names when a digit run follows them (`sha256`, `md5`, while `commit_sha` and `page_md` keep the exception), lists the SQL Server system tables and finds a credential compound or unambiguous system name at the end of a longer word behind at least two letters (`userpwd`, `usercred`, `apitoken`, `userhash`). Ordinary words that end in an ambiguous listed word (`timetable`, `monkey`, `bypass`, `basalt`, `possession`, `rehash`), `tokenizer`, `secretary`, ordinary words that merely begin like a listed word and short words such as `cmd` keep the exception.
